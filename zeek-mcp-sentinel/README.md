# zeek-mcp-sentinel

Paquet Zeek (format zkg) qui enrichit `http.log` pour détecter les serveurs
MCP (Model Context Protocol) vulnérables ou non conformes. Il fait partie de
MCP-SENTINEL ; `analyzer/zeek_parser.py` exploite ses colonnes.

## Colonnes ajoutées à http.log

| Colonne | Type | Contenu | Utilisée par |
|---------|------|---------|--------------|
| `auth_present` | bool | vrai si la requête portait `Authorization`, `X-API-Key`, `X-Auth-Token` ou `X-MCP-Token` ; **jamais la valeur** | AUTH_ABSENTE, INVENTAIRE_OUTILS_EXPOSE |
| `mcp_method_header` | string | valeur de l'en-tête `Mcp-Method` | DESYNC_EN_TETE_CORPS |
| `mcp_name_header` | string | valeur de l'en-tête `Mcp-Name` (outil, prompt, URI de ressource) | outil appelé, politique |
| `mcp_protocol_version` | string | valeur de l'en-tête `MCP-Protocol-Version` | VERSION_PROTOCOLE_OBSOLETE |
| `mcp_protocol_version_body` | string | version lue dans `params.protocolVersion` d'un `initialize` (époque héritée) ; une date de version, pas un secret | VERSION_PROTOCOLE_OBSOLETE |
| `mcp_tool_name_body` | string | nom de l'outil d'un `tools/call` (params.name, première clé) ; **jamais les arguments** ; option `MCPSentinel::log_tool_name` (T par défaut) | OUTIL_NON_AUTORISE (époque héritée), DESYNC_EN_TETE_CORPS sur le nom |
| `mcp_method_body` | string | méthode JSON-RPC lue dans les 4 premiers Ko du corps (jamais le corps ni les arguments) | toutes les règles de méthode, DESYNC_EN_TETE_CORPS |

Les en-têtes `Mcp-Method`, `Mcp-Name` et `MCP-Protocol-Version` sont définis
par la révision 2026-07-28 du protocole (transport Streamable HTTP) :
https://modelcontextprotocol.io/specification/2026-07-28/basic/transports/streamable-http

## Utilisation

Sans installation, sur une capture :

```bash
zeek -C -r capture.pcap ./zeek-mcp-sentinel/scripts LogAscii::use_json=T
```

Avec zkg (gestionnaire de paquets Zeek), depuis le dossier du dépôt :

```bash
zkg install ./zeek-mcp-sentinel
# puis ajouter "@load packages" à local.zeek si ce n'est pas déjà fait
```

Réglages : `redef MCPSentinel::corps_max_octets = 8192;` pour lire plus loin
dans le corps (4096 par défaut) ; `redef MCPSentinel::log_tool_name = F;` pour ne
pas journaliser le nom des outils appelés.

## Testé avec

Zeek 9.0.0 (image officielle `zeek/zeek:9.0.0`), sur la capture réelle du
labo `tests/fixtures/demo-mcp.pcap`. Résultat et comparaison avec Zeek
standard : `docs/ZEEK.md`. La dépendance déclarée (`zeek >=6.0.0`) correspond
aux fonctions utilisées ; seule la version 9.0.0 a été effectivement testée.

## Licence

Apache-2.0, comme le reste de MCP-SENTINEL.
