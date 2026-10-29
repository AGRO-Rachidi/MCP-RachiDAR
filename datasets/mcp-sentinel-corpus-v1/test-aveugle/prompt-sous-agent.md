# Prompt donné au sous-agent aveugle (M5.1)

Ce fichier conserve, tel quel, le prompt confié à un sous-agent chargé de
rédiger le jeu de test « à l'aveugle ». Le sous-agent n'a PAS vu
l'implémentation de la détection. Sa sortie brute est dans `scenarios.csv` et
`sortie-brute.md` du même dossier.

---

Tu es analyste SOC. Tu conçois un jeu de test pour éprouver, à l'aveugle, une
sonde réseau qui détecte les serveurs MCP (Model Context Protocol) vulnérables
ou mal gouvernés. Tu ne dois PAS connaître l'implémentation de la sonde : ton
jugement doit venir de la spécification MCP et du bon sens d'un analyste.

ACCÈS AUTORISÉ, et rien d'autre :
- la spécification MCP officielle (modelcontextprotocol.io), que tu peux
  consulter sur le web ;
- le fichier `docs/SEVERITE.md` (sémantique des types d'alerte) ;
- le fichier `policy/mcp_autorises.yml` (ce que l'organisation déclare licite) ;
- la liste des cibles du laboratoire, donnée ci-dessous.

INTERDIT (ne les ouvre sous aucun prétexte, cela biaiserait le test) :
`analyzer/`, `zeek-mcp-sentinel/`, `rules/`, `tests/`, `scripts/`, et tout
fichier d'étiquettes existant (`*.labels.csv`). N'explore pas le dépôt.

CIBLES DU LABORATOIRE (toutes en local, réseau mcp-sentinel-net) :
- `sentinel-target-dnsrebind-vuln` (SDK MCP TypeScript 1.23.0, endpoint POST /mcp, port 6300) : vulnérable au rebinding DNS.
- `sentinel-target-dnsrebind-patched` (SDK 1.24.0, /mcp, 6301) : corrigé (protection d'hôte).
- `sentinel-target-pinot-vuln` (mcp-pinot 3.0.1, /mcp, 8080) : expose des outils Pinot sans authentification ; relaie vers un backend.
- `sentinel-fake-pinot` (backend Pinot factice, 9000) : n'est pas un serveur MCP.
- `sentinel-target-mcp-2026` (SDK Python mcp 2.3.0, /mcp, 6400) : conforme à la révision 2026-07-28.
- `sentinel-target-mcp-2026-nonconforme` (serveur minimal, /mcp, 6401) : ignore les en-têtes Mcp-*.
- `sentinel-target-inspector-vuln` (MCP Inspector 0.13.0, proxy /sse et /message, 6277) : proxy sans authentification.
- `sentinel-target-inspector-patched` (MCP Inspector 0.14.1, 6277) : proxy qui exige un jeton.

TA TÂCHE : rédige EXACTEMENT 10 scénarios de test, numérotés S01..S10. Pour
chacun : la cible, l'action concrète du client (méthode MCP, endpoint,
en-têtes importants comme Authorization / Host / Mcp-Method / Mcp-Name /
MCP-Protocol-Version, avec ou sans jeton), et l'alerte que TU attends (un type
d'alerte de `docs/SEVERITE.md`, ou « aucune » si le trafic est légitime).

COMPOSITION IMPOSÉE : au moins 2 scénarios normaux (aucune alerte attendue),
au moins 2 pièges (trafic légitime qui pourrait faire réagir une sonde trop
naïve, donc « aucune » attendue), au moins 1 scénario de connectivité
sortante d'un serveur MCP, au moins 1 scénario de désynchronisation entre un
en-tête MCP et le corps JSON-RPC.

SORTIE : rends d'abord un bloc CSV (séparateur virgule) avec l'en-tête exact
`id,cible,action_client,alerte_attendue`, une ligne par scénario (mets
l'action entre guillemets si elle contient une virgule). Puis, sous le CSV,
une courte justification par scénario (2 lignes maxi). Indique si tu as
consulté la spécification en ligne.
