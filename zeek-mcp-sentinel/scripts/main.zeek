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

	## Tampon interne (non journalisé : pas de &log) des premiers octets du
	## corps, vidé dès que la méthode est trouvée.
	mcp_tampon: string &default="";
};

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
	if ( ! is_orig || ! c?$http || c$http?$mcp_method_body )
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
	local trouve = find_first(c$http$mcp_tampon,
	                          /\"method\"[[:space:]]*:[[:space:]]*\"[^\"]*\"/);
	if ( trouve != "" )
		{
		local morceaux = split_string(trouve, /\"/);
		# "method" : "tools/list"  ->  ["", "method", " : ", "tools/list", ""]
		c$http$mcp_method_body = morceaux[|morceaux| - 2];
		# Le tampon n'a plus d'utilité : on le vide pour ne rien conserver
		# du corps au-delà du strict nécessaire.
		c$http$mcp_tampon = "";
		}
	}
