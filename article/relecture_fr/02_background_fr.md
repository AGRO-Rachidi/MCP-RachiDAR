# Section 2 : Contexte, MCP vu depuis le réseau (version française, pour relecture)

Traduction fidèle de article/sections/02_background.tex.

---

**Le protocole.** MCP relie un client, intégré à une application d'IA, à des serveurs
qui exposent des outils, des ressources et des prompts. Les messages sont des requêtes
JSON-RPC 2.0, comme `tools/list`, qui renvoie l'inventaire des outils du serveur, et
`tools/call`, qui exécute un outil. Deux transports sont définis. Avec *stdio*, le client
lance le serveur comme un processus local et échange les messages par son entrée et sa
sortie standard ; aucun trafic réseau n'est produit. Avec *Streamable HTTP*, le serveur
est un service réseau, en général joint par des requêtes `POST` sur un point d'accès
unique comme `/mcp`. Des déploiements plus anciens utilisent aussi des points d'accès
séparés `/sse` et `/messages`. Cet article porte sur le cas HTTP, celui qui expose un
serveur au réseau.

**Deux époques du protocole.** Les révisions jusqu'à 2025-11-25 sont *à session*. Un
client ouvre une session par une requête `initialize` qui porte la version du protocole
dans ses paramètres, et un serveur HTTP peut ensuite rattacher les requêtes suivantes à
cette session par un en-tête `Mcp-Session-Id`. La révision 2026-07-28 est *sans état* :
il n'y a plus de poignée de main `initialize` ni de session au niveau du protocole.
Chaque requête porte sa version du protocole, l'identité du client et ses capacités dans
un objet `_meta`, et les serveurs doivent implémenter une méthode `server/discover`. Un
serveur peut prendre en charge les deux époques et choisir son comportement d'après la
première requête qu'il reçoit. En pratique, les deux époques coexistent : dans nos tests,
le SDK officiel Python (2.3.0) et le SDK officiel TypeScript (2.4.0 et 2.5.0) servaient les deux,
et les deux serveurs TypeScript plus anciens du laboratoire ne parlaient que l'époque à session.

**Des métadonnées dans les en-têtes HTTP.** La révision 2026-07-28 recopie des parties du
corps JSON-RPC dans des en-têtes HTTP, pour que les intermédiaires puissent router et
filtrer les requêtes sans lire le corps. `MCP-Protocol-Version` est obligatoire sur
chaque requête et `Mcp-Method` répète la méthode. Pour `tools/call`, `prompts/get` et
`resources/read`, `Mcp-Name` répète aussi la cible, c'est-à-dire le nom de l'outil ou du
prompt, ou l'URI de la ressource. Un serveur qui traite le corps doit rejeter une requête dont les
en-têtes le contredisent, avec le code HTTP `400` et l'erreur JSON-RPC `-32020`
(`HeaderMismatch`). La spécification en donne la raison : sinon, un répartiteur de charge
qui route d'après l'en-tête et un serveur qui exécute le corps verraient deux requêtes
différentes.

**Autorisation et exposition.** La spécification recommande que les serveurs
implémentent une authentification. Un serveur protégé répond à une requête non
authentifiée par un `401` et un défi `WWW-Authenticate: Bearer`, et publie des
métadonnées de ressource protégée (RFC 9728) qui indiquent au client un serveur
d'autorisation. La spécification exige aussi que les serveurs valident l'en-tête
`Origin` contre le rebinding DNS, et recommande que les serveurs locaux se lient à
`127.0.0.1`.

**Ce qu'un observateur passif peut voir.** Le tableau 1 résume les signaux dont dispose
un capteur passif. Quand HTTP circule en clair, ou est déchiffré par un proxy inverse
dont le SOC collecte le trafic ou les journaux, l'observateur voit la méthode, la cible,
la version du protocole, la présence ou non d'un en-tête `Authorization`, et la réponse
du serveur. Un observateur passif pourrait aussi lire des identifiants en clair ;
MCP-RachiDAR n'enregistre volontairement que la présence de l'en-tête, jamais sa valeur.
Quand TLS va de bout en bout, seules les métadonnées de connexion et le nom de serveur
indiqué par le client (SNI) restent visibles. Un serveur stdio ne produit aucun trafic
réseau ; seul un inventaire de poste peut le trouver.

**Tableau 1 : signaux dont dispose un observateur passif, selon l'époque du protocole.**

| Signal | jusqu'à 2025-11-25 | 2026-07-28 | sous TLS |
|---|---|---|---|
| Méthode JSON-RPC dans le corps | oui | oui | non |
| `initialize` avec la version | oui | non | non |
| Version dans le `_meta` de chaque requête | non | oui | non |
| En-tête `MCP-Protocol-Version` | facultatif (a) | obligatoire | non |
| En-têtes `Mcp-Method`, `Mcp-Name` | non | oui | non |
| Présence d'`Authorization` | oui | oui | non |
| Code de réponse (`401`, `400`...) | oui | oui | non |
| En-tête `Host` | oui | oui | non |
| Points d'accès, chronologie, SNI | oui | oui | oui |

(a) Les clients antérieurs à la révision 2025-06-18 ne l'envoient pas.

---

## Choix d'écriture (pour information)

- Section volontairement courte : les grandes conférences attendent un contexte réduit
  à ce qui sert à comprendre la suite, ici ce que voit le réseau.
- Le tableau 1 sert de référence aux sections 5 et 7 (ce que chaque sonde peut détecter).
