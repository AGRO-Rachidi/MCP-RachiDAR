# Inventaire des postes par osquery (M9.3)

Pack `osquery/mcp_sentinel_pack.conf`, parseur `analyzer/osquery_parser.py`,
graphe `analyzer/neo4j_peupler.py` (événements CONFIG_MCP_POSTE et
SERVEUR_POSTE_OBSERVE), démonstration `scripts/demo_osquery.sh` (poste simulé
`targets/poste-simule/`), preuves `docs/osquery_m9_3/`.

## Pourquoi

Beaucoup d'usages MCP sont LOCAUX : le client lance le serveur et lui parle par
stdio, sans un seul paquet réseau. Aucune sonde réseau ne peut les voir
(objection 3). osquery, agent libre très répandu dans les SOC, voit les fichiers
de configuration, les processus et les ports en écoute du poste.

## Ce que le pack demande

| Requête | Contenu | Minimisation |
|---|---|---|
| `mcp_configs_*` | fichiers de configuration MCP connus : chemin, date, taille, SHA-256 | le CONTENU n'est jamais lu (clés d'API possibles dans `env` ou `headers`) ; osquery 5.17.0 n'a d'ailleurs pas de table de lecture de lignes dans son cœur (vérifié) |
| `mcp_processus` | processus dont la ligne de commande évoque un serveur MCP | la ligne de commande est EXPURGÉE par le parseur avant toute sortie |
| `mcp_ports_ecoute` | ports TCP en écoute de ces processus | la ligne de commande n'est pas sélectionnée (le pid suffit) |
| `mcp_poste_adresses` | adresses IPv4 du poste | relie le poste aux observations réseau (même clé adresse, port) |

Chemins des configurations, vérifiés le 2026-11-09 dans la documentation
officielle de chaque client :

| Client | Chemins | Source |
|---|---|---|
| Claude Desktop | macOS `~/Library/Application Support/Claude/claude_desktop_config.json` ; Windows `%APPDATA%\Claude\claude_desktop_config.json` ; Linux `~/.config/Claude/claude_desktop_config.json` | https://modelcontextprotocol.io/docs/develop/connect-local-servers |
| Cursor | `~/.cursor/mcp.json` (global), `.cursor/mcp.json` (projet) | https://cursor.com/docs/context/mcp |
| VS Code | `.vscode/mcp.json` (espace de travail) ; `mcp.json` « dans le profil utilisateur ». Le dossier du profil par défaut est celui de `settings.json` (`%APPDATA%\Code\User`, `~/Library/Application Support/Code/User`, `~/.config/Code/User`) : le chemin complet est DÉDUIT, pas écrit tel quel dans la documentation ; les profils non par défaut ne sont pas couverts | https://code.visualstudio.com/docs/copilot/reference/mcp-configuration, https://code.visualstudio.com/docs/configure/settings |
| Copilot (sessions) | `~/.copilot/mcp-config.json` si `COPILOT_HOME` n'est pas défini | https://code.visualstudio.com/docs/copilot/customization/mcp-servers |
| Claude Code | `~/.claude.json` (portées locale et utilisateur) ; `.mcp.json` à la racine du projet | https://code.claude.com/docs/en/mcp |

Un `.mcp.json` de projet est aussi le format « portable » que VS Code peut lire :
le parseur ne tranche pas (`claude-code-ou-portable`). Fichiers de projet
cherchés à une ou deux profondeurs sous le dossier personnel seulement.

## Démonstration (2026-11-09)

Poste simulé jetable : l'utilisatrice alice, cinq fichiers de configuration
(chacun contenant un FAUX secret de test), trois VRAIS serveurs du SDK officiel
`mcp` 2.3.0 et deux leurres (un `http.server`, un processus dont un argument
contient « -mcp- »).

**Premier passage réel** (avant correction ; ces défauts n'étaient pas visibles
avec les tests sur données fabriquées) :

| Attendu | Obtenu | Cause |
|---|---|---|
| 5 configurations | 1 | `JOIN file ON f.path IN (...)` ne renvoie rien dans osquery ; corrigé en `LIKE` |
| 3 serveurs | 8 lignes, dont des doublons | enveloppes `su` et `bash -c` du même serveur ; regroupées par identité |
| ports 8765 et 8766 | aucun | sans `SYS_PTRACE`, osquery ne relie pas un port au processus d'un autre utilisateur dans un conteneur |
| aucun faux serveur | osquery lui-même | sa requête contient les motifs cherchés ; exclu |

**Après correction** :

| Observation | Résultat |
|---|---|
| Configurations | 5 sur 5, client juste pour chacune |
| `meteo-mcp` | stdio probable, 3 processus regroupés |
| `notes-mcp` | HTTP sur 0.0.0.0:8765, **exposé au réseau** |
| `agenda-mcp` | HTTP sur 127.0.0.1:8766, non exposé |
| Leurres | aucun retenu |
| Graphe Neo4j | 5 nœuds ConfigMCP et les serveurs reliés au poste, relus par Cypher |
| Faux secret dans les événements MCP-SENTINEL | 0 |
| Faux secret dans les sorties BRUTES d'osquery | 1 fichier (processus : la ligne de commande sert à l'identification) |

## Configurations DE PROJET : couverture mesurée (2026-12-03)

Demande du superviseur (point 5) ; arXiv:2611.12377 indique ne pas lire ces fichiers.
Banc `scripts/banc_osquery_projets.sh` : conteneur osquery 5.17.0 officiel, jetable,
sans réseau ; 9 configurations de projet (`.mcp.json`, `.cursor/mcp.json`,
`.vscode/mcp.json`) à des profondeurs et endroits réalistes, 1 témoin global, 1 leurre
(`mcp.json.bak`, ne doit pas sortir) et 20 000 fichiers ordinaires. La requête testée
est celle du pack (`mcp_configs_linux`). Preuves : `docs/osquery_projets_m10/`.

| | A (pack du commit e75d7b3) | B (pack corrigé) |
|---|---|---|
| Configurations trouvées | **4 sur 10** (3 projets sur 9) | **9 sur 10** (8 projets sur 9) |
| Leurre sorti | non | non |
| Durée de la requête | 4 mesures : 2 277, 655, 246, 242 ms | 5 mesures : 2 167, 935, 293, 288, 290 ms |

Les durées élevées sont les premiers passages de chaque série (explication probable,
non démontrée : démarrage à froid). Sur les mesures stables, la correction coûte
environ 45 ms par interrogation (une par heure).

Correction : recherche jusqu'à 5 dossiers sous le dossier personnel, et jusqu'à 3 sous
`/srv`, `/opt` et `/var/www` (requête en deux parties ; ces dernières lignes n'ont pas
de nom d'utilisateur). Le parcours récursif d'osquery (`%%`) a été essayé et ÉCARTÉ :
mesuré, il ne liste que des dossiers et n'accepte rien après lui (4 sur 10).

## Limites

- **Agent nécessaire** : seuls les postes GÉRÉS (osquery installé, en root) sont
  couverts ; un appareil non géré reste hors de portée.
- **Heuristique de ligne de commande** : un serveur nommé sans « mcp » ni
  paquet officiel n'est pas vu ; un outil quelconque nommé « mcp » peut l'être.
  En SQL, `_` est un joker : `%mcp_server%` reconnaît aussi `mcp/server`.
- **Les journaux d'osquery lui-même** contiennent la ligne de commande COMPLÈTE
  (secrets passés en argument compris), comme ceux de tout agent de ce type :
  l'expurgation de MCP-SENTINEL ne protège que ses propres sorties.
- **Seules les requêtes linux sont éprouvées** ; variantes darwin et windows
  écrites d'après la documentation, NON testées.
- **Identité instable** : un serveur dont les ports ne sont pas vus est rangé
  « stdio » sous une autre clé. Le graphe local garde trois nœuds erronés du
  premier passage (non supprimés sans accord ; requête de nettoyage proposée
  dans le rapport). À traiter par la fusion des vues (M9.5).
- Configurations de projet (mesuré le 2026-12-03) : le motif `%` d'osquery ne descend
  PAS dans les dossiers cachés ; un projet rangé sous `~/.local/...` (ou tout dossier
  dont le nom commence par un point) n'est pas vu. Au-delà de 5 niveaux sous le
  dossier personnel, ou ailleurs que `/srv`, `/opt` et `/var/www`, non plus.
- Requêtes macOS et Windows : configurations globales seulement ; les configurations
  de projet n'y sont PAS cherchées, faute de pouvoir les tester dans le laboratoire
  (règle : aucune configuration publiée sans test).
