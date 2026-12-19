# Section 2 : Contexte, MCP vu depuis le réseau (version française, pour relecture)

Traduction fidèle de article/sections/02_background.tex (version 2, 2026-12-16, revue de style du
2026-12-19).

---

Un client MCP vit dans une application d'IA et parle à des serveurs qui exposent des outils, des
ressources et des prompts. Les messages sont des requêtes JSON-RPC 2.0 : `tools/list` renvoie les
outils qu'un serveur propose, et `tools/call` en exécute un. Ces messages peuvent voyager de deux
façons. Avec *stdio*, le client lance le serveur comme un processus local et écrit sur son entrée
standard ; rien n'atteint jamais le réseau. Avec *Streamable HTTP*, le serveur est un service réseau qui
reçoit en général des requêtes `POST` sur un seul point d'accès, comme `/mcp` ; des déploiements
plus anciens en utilisent deux, `/sse` et `/messages`. Cet article traite du cas HTTP, parce que
c'est celui qui expose un serveur à d'autres machines.

## 2.1 Deux époques partagent le même réseau

Jusqu'à la révision 2025-11-25, le protocole est *à session*. Le client envoie d'abord une requête
`initialize` dont les paramètres portent la version du protocole, et un serveur HTTP peut ensuite
relier les requêtes suivantes par un en-tête `Mcp-Session-Id`. La révision 2026-07-28 est *sans
état* : la poignée de main et la session au niveau du protocole ont disparu. Chaque requête porte
sa version du protocole, l'identité du client et ses capacités dans un objet `_meta`, et les
serveurs doivent implémenter une nouvelle méthode, `server/discover`. Un serveur peut prendre en
charge les deux époques et décider, à la première requête, à laquelle il a affaire.

Aucune des deux époques n'a remplacé l'autre, si bien qu'une sonde doit gérer les deux. Dans nos tests, le SDK Python
officiel (2.3.0) et le SDK TypeScript officiel (2.4.0 et 2.5.0) servaient les deux époques, alors que
les deux serveurs TypeScript plus anciens de notre laboratoire ne parlaient que celle à session.

## 2.2 La nouvelle époque répète le corps dans les en-têtes

La révision 2026-07-28 recopie une partie du corps JSON-RPC dans des en-têtes HTTP, parce que les
routeurs et les filtres travaillent plus facilement sur des en-têtes que sur du JSON. `MCP-Protocol-Version`
est obligatoire sur chaque requête, et `Mcp-Method` répète la méthode. Pour `tools/call`,
`prompts/get` et `resources/read`, `Mcp-Name` répète aussi la cible (le nom de l'outil ou du prompt,
ou l'URI de la ressource).

La même information existe désormais en double, et rien n'oblige les deux copies à concorder. Si
elles divergent, un répartiteur de charge qui route d'après l'en-tête et un serveur qui exécute le
corps agissent sur deux requêtes différentes. La spécification l'avait vu venir : un serveur qui traite le corps doit
rejeter une telle requête avec le code HTTP `400` et l'erreur JSON-RPC `-32020` (`HeaderMismatch`).
Savoir si les implémentations le font vraiment est l'objet de la section 7.5.

## 2.3 Ce qu'un simple auditeur peut lire, et ce qu'il ne peut pas

La spécification recommande l'authentification mais ne l'exige pas. Un serveur qui l'impose répond à
une requête non authentifiée par un `401` et un défi `WWW-Authenticate: Bearer`, et publie des
métadonnées (RFC 9728) qui disent au client quel serveur d'autorisation contacter. Les serveurs
doivent aussi valider l'en-tête `Origin` contre le rebinding DNS, et les serveurs locaux devraient se
lier à `127.0.0.1`.

Une machine qui ne fait qu'écouter peut voir une bonne partie de tout cela (tableau 1). Quand
HTTP circule en clair, ou quand un proxy inverse termine la connexion TLS et que le SOC collecte son
trafic ou ses journaux, un observateur peut lire la méthode, la cible, la version du protocole et la
réponse du serveur, et dire si la requête avait un en-tête `Authorization`. Il pourrait aussi lire
l'identifiant lui-même ; MCP-RachiDAR enregistre délibérément la seule présence de l'en-tête et n'en
garde jamais la valeur. Avec un TLS de bout en bout, il ne reste que les métadonnées de connexion
et le nom de serveur annoncé par le client (SNI). Quant à un serveur stdio, il ne laisse aucune
trace sur le réseau, et seul un inventaire de la machine peut le trouver.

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
