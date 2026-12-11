##! MCP-RachiDAR : enrichissement de http.log pour le protocole MCP.
##!
##! Pourquoi ce script : par défaut, http.log ne contient ni les en-têtes
##! d'authentification, ni les en-têtes propres à MCP, ni le corps des
##! requêtes. Sans eux, une sonde qui lit Zeek ne peut détecter ni l'absence
##! d'authentification, ni la méthode MCP (tools/list, tools/call...), ni la
##! désynchronisation entre en-têtes et corps exigée par la spécification
##! 2026-07-28. Ce script ajoute cinq colonnes, et seulement ce qui est
##! nécessaire à la détection.
##!
##! Principe de minimisation (données personnelles et secrets) :
##!   - la VALEUR d'un en-tête d'authentification n'est JAMAIS journalisée,
##!     seulement sa présence (un booléen) ;
##!   - le corps n'est JAMAIS journalisé : on n'en garde en mémoire que les
##!     premiers octets, le temps d'y lire le nom de la méthode JSON-RPC, puis
##!     on vide le tampon ; les arguments des outils ne sont jamais extraits.

module MCPRachiDAR;

export {
	## Nombre maximal d'octets du corps de requête examinés pour trouver la
	## méthode JSON-RPC. Le champ "method" figure en tête des messages
	## produits par les SDK officiels ; 4 Ko suffisent largement et bornent
	## la mémoire consommée par connexion, même face à un corps énorme.
	const corps_max_octets: count = 4096 &redef;

	## Noms d'en-têtes (en majuscules, comme Zeek les normalise) qui portent
	## une authentification. Même liste que AUTH_HEADERS dans
	## analyzer/mcp_common.py, pour que les deux sondes jugent pareil.
	## Journaliser le NOM de l'outil appelé (params.name d'un tools/call),
	## jamais ses arguments. Activé par défaut : un nom d'outil n'est ni une
	## donnée personnelle ni un secret, et il est indispensable à la règle
	## OUTIL_NON_AUTORISE sur l'époque héritée, qui n'a pas d'en-tête Mcp-Name.
	## Désactivable : redef MCPRachiDAR::log_tool_name = F;
	const log_tool_name: bool = T &redef;

	const entetes_auth: set[string] = {
		"AUTHORIZATION", "X-API-KEY", "X-AUTH-TOKEN", "X-MCP-TOKEN",
	} &redef;
}

# Nouvelles colonnes de http.log. &log les rend visibles dans le journal ;
# &optional laisse la colonne vide quand l'information n'existe pas (par
# exemple mcp_name_header sur un tools/list, qui n'a pas d'en-tête Mcp-Name).
redef record HTTP::Info += {
	## Vrai si la requête portait au moins un en-tête d'authentification.
	## Valeur par défaut F : l'absence d'en-tête est elle-même l'information
	## recherchée (règle AUTH_ABSENTE).
	auth_present: bool &log &default=F;
	## Valeur de l'en-tête Mcp-Method (révision 2026-07-28 : recopie la
	## méthode JSON-RPC pour que les passerelles routent sans lire le corps).
	mcp_method_header: string &log &optional;
	## Valeur de l'en-tête Mcp-Name (nom de l'outil, du prompt ou URI de la
	## ressource, pour tools/call, prompts/get, resources/read).
	mcp_name_header: string &log &optional;
	## Valeur de l'en-tête MCP-Protocol-Version (version du protocole).
	mcp_protocol_version: string &log &optional;
	## Méthode JSON-RPC lue dans le corps : c'est ce que le serveur EXÉCUTE.
	## La comparer à mcp_method_header révèle une désynchronisation.
	mcp_method_body: string &log &optional;
	## Nom de l'outil lu dans le corps d'un tools/call (params.name), si
	## log_tool_name est actif. Comparé à mcp_name_header, il révèle aussi une
	## désynchronisation portant sur le nom.
	mcp_tool_name_body: string &log &optional;
	## Version du protocole lue dans le corps d'un initialize
	## (params.protocolVersion). À l'époque héritée, la version n'est portée
	## que par le corps (pas d'en-tête) : sans cela, VERSION_PROTOCOLE_OBSOLETE
	## serait indécidable côté Zeek. Une date de version n'est pas un secret.
	mcp_protocol_version_body: string &log &optional;
	## Version du protocole portée par le _meta du corps (révision 2026-07-28,
	## clé io.modelcontextprotocol/protocolVersion). Comparée à l'en-tête
	## MCP-Protocol-Version, elle révèle une désynchronisation de VERSION
	## (Server Validation de la spec : un en-tête contredisant le corps DOIT
	## être rejeté). Sans cela, ce conflit échappait à Zeek. Une date de
	## version n'est pas un secret.
	mcp_meta_version_body: string &log &optional;
	## Vrai si le corps portait PLUSIEURS clés "method" au niveau racine d'un
	## objet. Un SDK légitime n'en produit jamais : c'est la marque d'une
	## tentative d'évasion (les serveurs retiennent la DERNIÈRE clé, d'où le
	## choix de mcp_method_body). Ajouté en mission 7-bis.
	mcp_methode_dupliquee: bool &log &optional;

	## Tampon interne (non journalisé : pas de &log) des premiers octets du
	## corps, vidé dès que tout le nécessaire est extrait.
	mcp_tampon: string &default="";
};

# Vrai quand tout le nécessaire a été extrait du corps : la méthode, et selon
# la méthode, le nom d'outil (tools/call) ou la version (initialize). Tant que
# ce n'est pas le cas, on continue d'accumuler le corps.
function mcp_extraction_terminee(c: connection): bool
	{
	if ( ! c$http?$mcp_method_body )
		return F;
	local m = c$http$mcp_method_body;
	if ( log_tool_name && m == "tools/call" && ! c$http?$mcp_tool_name_body )
		return F;
	if ( m == "initialize" && ! c$http?$mcp_protocol_version_body )
		return F;
	# Requête moderne (en-tête Mcp-Method présent) : attendre aussi la version
	# du _meta, pour pouvoir la comparer à l'en-tête MCP-Protocol-Version. Sinon
	# l'extraction se terminerait dès la méthode lue et viderait le tampon avant
	# le _meta, qui vient après params dans le corps.
	if ( c$http?$mcp_method_header && ! c$http?$mcp_meta_version_body )
		return F;
	return T;
	}

# Lecture des en-têtes de la REQUÊTE (is_orig = vrai : côté client).
# On ignore ceux de la réponse, qui ne disent rien de l'authentification
# présentée par le client.
event http_header(c: connection, is_orig: bool, original_name: string,
                  name: string, value: string)
	{
	if ( ! is_orig || ! c?$http )
		return;

	if ( name in entetes_auth )
		{
		# Seulement la présence. Ne JAMAIS recopier "value" ici : ce serait
		# écrire des jetons d'accès en clair dans les journaux du SOC.
		c$http$auth_present = T;
		return;
		}

	switch ( name )
		{
		case "MCP-METHOD":
			c$http$mcp_method_header = value;
			break;
		case "MCP-NAME":
			c$http$mcp_name_header = value;
			break;
		case "MCP-PROTOCOL-VERSION":
			c$http$mcp_protocol_version = value;
			break;
		}
	}

# Décode les échappements JSON qu'un attaquant peut glisser dans une valeur
# sans en changer le sens pour le serveur : \/ (barre oblique) et \u00XX
# (caractère ASCII). Les noms de méthodes MCP sont en ASCII : on ne décode que
# cette plage. Sans cela, "tools/l\u0069st" ou "tools\/list" n'étaient pas
# reconnus comme tools/list (évasions mesurées en M7.4 et 7B.2).
function decoder_echappements(s: string): string
	{
	local r = subst_string(s, "\\/", "/");
	local motifs = find_all_ordered(r, /\\u00[0-9a-fA-F]{2}/);
	for ( i in motifs )
		r = subst_string(r, motifs[i], hexstr_to_bytestring(motifs[i][4:6]));
	return r;
	}

# Audit du 2026-12-10, constat 7 : en JSON, "\u006dethod" EST la clé "method" pour le
# serveur, mais ne contient pas le texte « method » : la requête entière échappait au
# paquet. On décode donc le corps avant de chercher, mais SEULEMENT les caractères sans
# rôle dans la syntaxe JSON (lettres, chiffres, - . / _) : décoder un guillemet échappé
# (\u0022) permettrait au contraire de fabriquer une fausse clé dans une valeur.
function decoder_neutres(s: string): string
	{
	if ( /\\/ !in s )
		return s;
	local r = subst_string(s, "\\/", "/");
	local faits: set[string] = set();
	for ( _, m in find_all_ordered(r, /\\u00(2[d-fD-F]|3[0-9]|4[1-9a-fA-F]|5[0-9aAfF]|6[1-9a-fA-F]|7[0-9aA])/) )
		{
		if ( m in faits )
			next;
		add faits[m];
		r = subst_string(r, m, hexstr_to_bytestring(m[4:6]));
		}
	return r;
	}

# Nom de l'outil d'un tools/call : seulement quand "name" est la PREMIÈRE clé
# de params (forme des SDK officiels ; voir la prudence plus bas).
function extraire_nom_outil(tampon: string): string
	{
	local nom = find_first(tampon,
	    /\"params\"[[:space:]]*:[[:space:]]*\{[[:space:]]*\"name\"[[:space:]]*:[[:space:]]*\"[^\"]*\"/);
	if ( nom == "" )
		return "";
	local parties = split_string(nom, /\"/);
	return decoder_echappements(parties[|parties| - 2]);
	}

# Valeurs des clés "method" du NIVEAU RACINE du message, dans l'ordre :
# profondeur 1 pour un objet, 2 pour un lot JSON-RPC (tableau). Parcours
# caractère par caractère qui suit les chaînes et l'imbrication : une clé
# "method" imbriquée dans params est ignorée. Coûteux en langage Zeek : il n'est
# appelé que si le corps contient au moins deux clés "method" (http_end_entity).
function methodes_racine(s: string): vector of string
	{
	local res: vector of string = vector();
	local prof: int = 0;
	local dans_chaine = F;
	local echappe = F;
	local debut = 0;
	local cle = "";
	local attend_valeur = F;
	local niveau: int = 1;
	local tete = strip(s);
	if ( |tete| > 0 && tete[0] == "[" )
		niveau = 2;
	local i = 0;
	while ( i < |s| )
		{
		local ch = s[i];
		if ( dans_chaine )
			{
			if ( echappe )
				echappe = F;
			else if ( ch == "\\" )
				echappe = T;
			else if ( ch == "\"" )
				{
				dans_chaine = F;
				if ( prof == niveau )
					{
					if ( attend_valeur )
						{
						res[|res|] = decoder_echappements(s[debut:i]);
						attend_valeur = F;
						}
					else
						cle = s[debut:i];
					}
				}
			}
		else if ( ch == "\"" )
			{
			dans_chaine = T;
			debut = i + 1;
			}
		else if ( ch == "{" || ch == "[" )
			++prof;
		else if ( ch == "}" || ch == "]" )
			--prof;
		else if ( ch == ":" && prof == niveau )
			{
			attend_valeur = ( decoder_echappements(cle) == "method" );
			cle = "";
			}
		else if ( ch == "," && prof == niveau )
			{
			attend_valeur = F;
			cle = "";
			}
		++i;
		}
	return res;
	}

# Morceaux du corps de la REQUÊTE, au fil de leur arrivée. Un corps peut être
# découpé en plusieurs segments TCP : on accumule jusqu'à corps_max_octets.
event http_entity_data(c: connection, is_orig: bool, length: count, data: string)
	{
	if ( ! is_orig || ! c?$http )
		return;
	# On accumule le corps jusqu'à la borne MÊME une fois la méthode lue : une
	# seconde clé "method" (doublon, évasion 7B.2) peut arriver plus loin. Le
	# tampon n'est jamais journalisé et il est vidé à la fin du corps
	# (http_end_entity) ; avant la mission 7-bis, il l'était dès l'extraction.
	local deja = |c$http$mcp_tampon|;
	if ( deja < corps_max_octets )
		{
		# On ne garde que ce qui manque pour atteindre la borne.
		local reste = corps_max_octets - deja;
		if ( |data| > reste )
			c$http$mcp_tampon += data[0:reste];
		else
			c$http$mcp_tampon += data;
		}

	# Tout est déjà extrait : inutile de relancer les recherches.
	if ( mcp_extraction_terminee(c) )
		return;

	local corps = decoder_neutres(c$http$mcp_tampon);

	# Recherche textuelle de "method":"..." plutôt qu'un analyseur JSON
	# complet : le corps peut être incomplet (tronqué à la borne ou encore en
	# transit), cas où un analyseur JSON échouerait. Limite assumée : si un
	# objet imbriqué contenant une clé "method" précédait la méthode
	# principale, on lirait la mauvaise valeur ; les SDK officiels placent la
	# méthode avant "params".
	if ( ! c$http?$mcp_method_body )
		{
		local trouve = find_first(corps,
		                          /\"method\"[[:space:]]*:[[:space:]]*\"[^\"]*\"/);
		if ( trouve != "" )
			{
			local morceaux = split_string(trouve, /\"/);
			# "method" : "tools/list"  ->  ["", "method", " : ", "tools/list", ""]
			c$http$mcp_method_body = decoder_echappements(morceaux[|morceaux| - 2]);
			}
		}

	# Nom de l'outil : seulement quand "name" est la PREMIÈRE clé de params
	# ("params":{"name":"x", ...}), forme produite par les SDK officiels.
	# Pourquoi cette prudence : ailleurs dans params, une clé "name" peut
	# appartenir à clientInfo (_meta de l'époque 2026-07-28) ; mieux vaut ne
	# rien journaliser qu'un faux nom. Les arguments ne sont jamais lus.
	if ( log_tool_name && c$http?$mcp_method_body &&
	     c$http$mcp_method_body == "tools/call" && ! c$http?$mcp_tool_name_body )
		{
		local nom = extraire_nom_outil(corps);
		if ( nom != "" )
			c$http$mcp_tool_name_body = nom;
		}

	# Version du protocole, pour un initialize (époque héritée) : la valeur de
	# params.protocolVersion. Une date de version, pas un secret.
	if ( c$http?$mcp_method_body && c$http$mcp_method_body == "initialize" &&
	     ! c$http?$mcp_protocol_version_body )
		{
		local ver = find_first(corps,
		    /\"protocolVersion\"[[:space:]]*:[[:space:]]*\"[^\"]*\"/);
		if ( ver != "" )
			{
			local pv = split_string(ver, /\"/);
			c$http$mcp_protocol_version_body = decoder_echappements(pv[|pv| - 2]);
			}
		}

	# Version portée par le _meta du corps (révision 2026-07-28). Tentée sur
	# toute requête : le _meta vient après params, donc après la méthode et le
	# nom d'outil. Une date de version, pas un secret.
	if ( ! c$http?$mcp_meta_version_body )
		{
		local mv = find_first(corps,
		    /\"io\.modelcontextprotocol\/protocolVersion\"[[:space:]]*:[[:space:]]*\"[^\"]*\"/);
		if ( mv != "" )
			{
			local mvp = split_string(mv, /\"/);
			c$http$mcp_meta_version_body = decoder_echappements(mvp[|mvp| - 2]);
			}
		}

	# Le tampon est vidé à la fin du corps (http_end_entity), pas ici : voir
	# plus haut pourquoi on le garde jusque-là.
	}

# Fin du corps de la requête : on tranche les cas où la première clé "method"
# trouvée n'est pas celle que le serveur exécute, puis on vide le tampon.
# - objet avec plusieurs clés "method" au niveau racine : la DERNIÈRE (les
#   parseurs JSON des serveurs gardent la dernière ; en 7B.2, Zeek lisait la
#   première et croyait voir un tools/list anodin pendant que le serveur
#   exécutait un tools/call) ;
# - lot JSON-RPC : la première méthode notable (tools/list, tools/call),
#   sinon la première ; même choix que la sonde PCAP (extraire_json_rpc).
event http_end_entity(c: connection, is_orig: bool)
	{
	if ( ! is_orig || ! c?$http )
		return;
	local tampon = decoder_neutres(c$http$mcp_tampon);
	c$http$mcp_tampon = "";
	if ( ! c$http?$mcp_method_body )
		return;
	# Chemin rapide : une seule clé "method", la valeur déjà lue est la bonne.
	if ( |find_all_ordered(tampon, /\"method\"[[:space:]]*:/)| < 2 )
		return;
	local v = methodes_racine(tampon);
	if ( |v| == 0 )
		return;
	local tete = strip(tampon);
	local choix = v[|v| - 1];
	if ( |tete| > 0 && tete[0] == "[" )
		{
		choix = v[0];
		for ( i in v )
			if ( v[i] == "tools/list" || v[i] == "tools/call" )
				{
				choix = v[i];
				break;
				}
		}
	else if ( |v| >= 2 )
		c$http$mcp_methode_dupliquee = T;
	if ( choix == c$http$mcp_method_body )
		return;
	c$http$mcp_method_body = choix;
	# La méthode a changé : le nom d'outil n'avait pas été cherché.
	if ( log_tool_name && choix == "tools/call" && ! c$http?$mcp_tool_name_body )
		{
		local nom = extraire_nom_outil(tampon);
		if ( nom != "" )
			c$http$mcp_tool_name_body = nom;
		}
	}
