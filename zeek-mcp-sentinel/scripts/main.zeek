##! MCP-SENTINEL : enrichissement de http.log pour le protocole MCP.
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

module MCPSentinel;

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
	## Désactivable : redef MCPSentinel::log_tool_name = F;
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

# Morceaux du corps de la REQUÊTE, au fil de leur arrivée. Un corps peut être
# découpé en plusieurs segments TCP : on accumule jusqu'à corps_max_octets.
event http_entity_data(c: connection, is_orig: bool, length: count, data: string)
	{
	if ( ! is_orig || ! c?$http )
		return;
	# Tout est déjà extrait : plus besoin de lire ce corps.
	if ( mcp_extraction_terminee(c) )
		return;

	local deja = |c$http$mcp_tampon|;
	if ( deja >= corps_max_octets )
		return;

	# On ne garde que ce qui manque pour atteindre la borne.
	local reste = corps_max_octets - deja;
	if ( |data| > reste )
		c$http$mcp_tampon += data[0:reste];
	else
		c$http$mcp_tampon += data;

	# Recherche textuelle de "method":"..." plutôt qu'un analyseur JSON
	# complet : le corps peut être incomplet (tronqué à la borne ou encore en
	# transit), cas où un analyseur JSON échouerait. Limite assumée : si un
	# objet imbriqué contenant une clé "method" précédait la méthode
	# principale, on lirait la mauvaise valeur ; les SDK officiels placent la
	# méthode avant "params".
	if ( ! c$http?$mcp_method_body )
		{
		local trouve = find_first(c$http$mcp_tampon,
		                          /\"method\"[[:space:]]*:[[:space:]]*\"[^\"]*\"/);
		if ( trouve != "" )
			{
			local morceaux = split_string(trouve, /\"/);
			# "method" : "tools/list"  ->  ["", "method", " : ", "tools/list", ""]
			c$http$mcp_method_body = morceaux[|morceaux| - 2];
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
		local nom = find_first(c$http$mcp_tampon,
		    /\"params\"[[:space:]]*:[[:space:]]*\{[[:space:]]*\"name\"[[:space:]]*:[[:space:]]*\"[^\"]*\"/);
		if ( nom != "" )
			{
			local parties = split_string(nom, /\"/);
			c$http$mcp_tool_name_body = parties[|parties| - 2];
			}
		}

	# Version du protocole, pour un initialize (époque héritée) : la valeur de
	# params.protocolVersion. Une date de version, pas un secret.
	if ( c$http?$mcp_method_body && c$http$mcp_method_body == "initialize" &&
	     ! c$http?$mcp_protocol_version_body )
		{
		local ver = find_first(c$http$mcp_tampon,
		    /\"protocolVersion\"[[:space:]]*:[[:space:]]*\"[^\"]*\"/);
		if ( ver != "" )
			{
			local pv = split_string(ver, /\"/);
			c$http$mcp_protocol_version_body = pv[|pv| - 2];
			}
		}

	# Version portée par le _meta du corps (révision 2026-07-28). Tentée sur
	# toute requête : le _meta vient après params, donc après la méthode et le
	# nom d'outil. Une date de version, pas un secret.
	if ( ! c$http?$mcp_meta_version_body )
		{
		local mv = find_first(c$http$mcp_tampon,
		    /\"io\.modelcontextprotocol\/protocolVersion\"[[:space:]]*:[[:space:]]*\"[^\"]*\"/);
		if ( mv != "" )
			{
			local mvp = split_string(mv, /\"/);
			c$http$mcp_meta_version_body = mvp[|mvp| - 2];
			}
		}

	# Le tampon n'a plus d'utilité une fois tout extrait : on le vide pour ne
	# rien conserver du corps au-delà du strict nécessaire.
	if ( mcp_extraction_terminee(c) )
		c$http$mcp_tampon = "";
	}
