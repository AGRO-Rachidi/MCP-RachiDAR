# Journal des versions du corpus

## v1.3 (2026-10-31)

- Ajout aux negatifs-difficiles/ des protocoles les plus confusables (M6.3) :
  A2A (Agent2Agent, SDK officiel a2a-sdk 1.3.0, requetes message/send, tasks/get...)
  et LSP (Language Server Protocol sur HTTP, initialize, textDocument/*). Trafic
  produit par nous. Verite terrain : ni A2A ni LSP ne sont du MCP.
- Resultat : A2A 0 faux positif ; LSP 3 faux positifs d'abord (initialize
  partage avec MCP herite), puis 0 apres correction (un initialize n'est MCP que
  s'il porte protocolVersion). Deux scores dans docs/EVALUATION.md partie 3.
- Nouvelles empreintes SHA-256.

## v1.2 (2026-10-29)

- Ajout du dossier `negatifs-difficiles/` (M5.2) : captures de VRAIS logiciels
  tiers parlant JSON / JSON-RPC 2.0 en clair sans être des serveurs MCP (geth
  v1.13.15 en JSON-RPC 2.0, rqlite 8.26.7, CouchDB 3.3.3). Trafic produit par
  nous, images figées par digest. Vérité terrain : aucun serveur MCP.
- Résultat : zéro faux positif sur les deux sondes (voir
  `negatifs-difficiles/resultats.csv` et `docs/EVALUATION.md` partie 3).
- Ajout du dossier `test-aveugle/` déjà introduit en M5.1 (jeu de test de
  généralisation tenu à l'écart).
- Nouvelles empreintes SHA-256.

## v1.1 (2026-10-28)

- Ajout d'une quatrième capture : `heritee-inspector-cve-2025-49596` (proxy
  MCP Inspector 0.13.0 vulnérable contre 0.14.1 corrigé, CVE-2025-49596),
  8 flux. Rejeu RÉEL de la CVE : la version vulnérable n'exige aucun jeton
  (codes 500 sur /sse, 404 sur /message), la corrigée répond 401.
- Toutes les captures régénérées avec les adresses IP FIXES des cibles
  (172.20.10.x), pour que `docker compose` reproduise le corpus à l'identique
  d'une session à l'autre (fin de la réattribution d'adresses).
- Journaux Zeek régénérés avec le paquet étendu : il lit désormais le nom de
  l'outil (`mcp_tool_name_body`) et la version du corps d'un `initialize`
  (`mcp_protocol_version_body`).
- Total : 48 flux MCP étiquetés (40 en v1 + 8 Inspector). Nouvelles empreintes
  SHA-256.
- Résultats de référence (scripts/evaluer_corpus.py) : sonde PCAP 48/48 et
  Zeek + paquet 48/48, avec ET sans politique.

## v1.0 (2026-10-24)

- Version initiale : trois captures (dnsrebind, pinot, 2026-07-28), 40 flux
  étiquetés, journaux Zeek, licence CC BY 4.0.
