# zeek-mcp-rachidar

Paquet Zeek (format zkg) qui enrichit `http.log` pour détecter les serveurs
MCP (Model Context Protocol) vulnérables ou non conformes. Il fait partie de
MCP-RachiDAR ; `analyzer/zeek_parser.py` exploite ses colonnes.

## Colonnes ajoutées à http.log

| Colonne | Type | Contenu | Utilisée par |
|---------|------|---------|--------------|
| `auth_present` | bool | vrai si la requête portait `Authorization`, `X-API-Key`, `X-Auth-Token` ou `X-MCP-Token` ; **jamais la valeur** | AUTH_ABSENTE, INVENTAIRE_OUTILS_EXPOSE |
| `mcp_method_header` | string | valeur de l'en-tête `Mcp-Method` | DESYNC_EN_TETE_CORPS |
| `mcp_name_header` | string | valeur de l'en-tête `Mcp-Name` (outil, prompt, URI de ressource) | outil appelé, politique |
| `mcp_protocol_version` | string | valeur de l'en-tête `MCP-Protocol-Version` | VERSION_PROTOCOLE_OBSOLETE |
| `mcp_protocol_version_body` | string | version lue dans `params.protocolVersion` d'un `initialize` (époque héritée) ; une date de version, pas un secret | VERSION_PROTOCOLE_OBSOLETE |
| `mcp_tool_name_body` | string | nom de l'outil d'un `tools/call` (params.name, première clé) ; **jamais les arguments** ; option `MCPRachiDAR::log_tool_name` (T par défaut) | OUTIL_NON_AUTORISE (époque héritée), DESYNC_EN_TETE_CORPS sur le nom |
| `mcp_method_body` | string | méthode JSON-RPC lue dans les 4 premiers Ko du corps (jamais le corps ni les arguments) ; échappements JSON décodés ; en cas de clé dupliquée, la DERNIÈRE (celle que le serveur exécute) | toutes les règles de méthode, DESYNC_EN_TETE_CORPS |
| `mcp_meta_version_body` | string | version portée par le `_meta` du corps (clé `io.modelcontextprotocol/protocolVersion`, révision 2026-07-28) ; une date de version, pas un secret | DESYNC_EN_TETE_CORPS sur la version |
| `mcp_methode_dupliquee` | bool | vrai si l'objet JSON-RPC portait plusieurs clés `method` au niveau racine ; un SDK légitime n'en produit jamais (ajouté en mission 7-bis) | indice d'évasion pour l'analyste |
| `mcp_lot` | vector of string | membres d'un lot JSON-RPC (méthode et nom d'outil), au plus 100 ; **jamais les arguments** | chaque appel d'un lot est jugé |
| `mcp_lot_excessif` | bool | lot trop gros pour être détaillé en entier | EVASION_SUSPECTE |
| `mcp_nom_illisible` | bool | `tools/call` dont le nom d'outil n'a pas pu être lu | EVASION_SUSPECTE |
| `mcp_charset` | string | jeu de caractères déclaré, s'il change la lecture d'un JSON (UTF-7, UTF-16...) | EVASION_SUSPECTE |
| `mcp_anomalie_tcp` | string | octets TCP contradictoires, ou données après un RST | EVASION_SUSPECTE |

Les en-têtes `Mcp-Method`, `Mcp-Name` et `MCP-Protocol-Version` sont définis
par la révision 2026-07-28 du protocole (transport Streamable HTTP) :
https://modelcontextprotocol.io/specification/2026-07-28/basic/transports/streamable-http

## Robustesse aux évasions (mission 7-bis)

Mesurée par le banc `scripts/banc_evasion.sh` (voir `docs/BANC_EVASION.md`) :

- les valeurs extraites sont DÉCODÉES (`\/` et `\u00XX`) : `"tools/l\u0069st"`
  et `"tools\/list"` sont bien lus comme `tools/list` ;
- si le corps contient plusieurs clés `method`, un parcours qui suit
  l'imbrication retient la clé du NIVEAU RACINE que le serveur exécute (la
  dernière pour un objet ; la première méthode notable pour un lot). Ce parcours,
  coûteux en langage Zeek, n'est lancé que s'il y a au moins deux clés
  `method` : le trafic ordinaire garde le chemin rapide ;
- pour cela, le tampon du corps (au plus `corps_max_octets`, jamais journalisé)
  est conservé jusqu'à la fin du corps de la requête, puis vidé. Avant la
  mission 7-bis, il était vidé dès la méthode lue : léger recul de
  minimisation, borné et assumé ;
- LIMITE non corrigeable par conception : une méthode placée après plus de
  `corps_max_octets` octets de corps (bourrage) échappe au paquet. Élargir la
  fenêtre (`redef`) déplace la borne sans la supprimer, au prix de la mémoire par
  connexion. La sonde PCAP, qui lit tout le corps, couvre ce cas.

## Utilisation

Sans installation, sur une capture :

```bash
zeek -C -r capture.pcap ./zeek-mcp-rachidar/scripts LogAscii::use_json=T
```

Avec zkg (gestionnaire de paquets Zeek), depuis le dossier du dépôt :

```bash
zkg install ./zeek-mcp-rachidar
# puis ajouter "@load packages" à local.zeek si ce n'est pas déjà fait
```

Réglages : `redef MCPRachiDAR::corps_max_octets = 8192;` pour lire plus loin
dans le corps (4096 par défaut) ; `redef MCPRachiDAR::log_tool_name = F;` pour ne
pas journaliser le nom des outils appelés.

## Testé avec

Zeek 9.0.0 (image officielle `zeek/zeek:9.0.0`), sur la capture réelle du
labo `tests/fixtures/demo-mcp.pcap`. Résultat et comparaison avec Zeek
standard : `docs/ZEEK.md`. La dépendance déclarée (`zeek >=6.0.0`) correspond
aux fonctions utilisées ; seule la version 9.0.0 a été effectivement testée.

## Licence

Apache-2.0, comme le reste de MCP-RachiDAR.
