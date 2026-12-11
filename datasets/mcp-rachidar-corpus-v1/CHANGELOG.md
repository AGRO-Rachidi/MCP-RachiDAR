# Journal des versions du corpus

## v1.6 (2026-11-02, mission 7-bis)

- Journaux Zeek des 8 captures (`zeek/`) REGENERES avec le paquet
  `zeek-mcp-rachidar` corrige en 7B.2 (decodage des echappements JSON, cle
  "method" dupliquee, champ `mcp_methode_dupliquee`).
- CORRECTION d'une incoherence anterieure, decouverte a cette occasion : les
  journaux des 4 captures principales dataient de la v1.1 (2026-10-28), alors
  que le paquet extrait `mcp_meta_version_body` depuis le 2026-10-29 (M5.1). Ils
  etaient donc perimes par rapport au paquet publie. Effet : seul
  `moderne-2026-07-28` change (16 requetes portent desormais la version de leur
  `_meta`) ; les 7 autres sont identiques champ par champ. Le verdict n'etait
  pas fausse (en-tete et `_meta` concordent dans cette capture) : 48/48 avant et
  apres, avec et sans politique.
- Nouvelles empreintes SHA-256.

## v1.5 (2026-11-02, mission 7-bis)

- Ajout de `clients-reels/mcp-2026-07-28-python.pcap` : VRAI trafic de la
  revision 2026-07-28, produit par le client officiel Python `mcp` 2.3.0 via
  l'API haut niveau `mcp.Client(url, mode="auto")` (sonde `server/discover`)
  vers target-mcp-2026. Version negociee verifiee : 2026-07-28.
- CORRECTION de la v1.4 : elle affirmait qu'aucun vrai client ne produisait de
  trafic 2026-07-28. C'etait faux pour le SDK Python (vrai seulement pour le SDK
  TypeScript 2.4.0). Son `ClientSession.initialize()` est plafonne a 2025-11-25,
  d'ou l'erreur initiale.
- Resultat : AUTH_ABSENTE 3 et INVENTAIRE_OUTILS_EXPOSE 1 (PCAP = Zeek), aucune
  VERSION_PROTOCOLE_OBSOLETE avec politique (2026-07-28 est courante).
  `resultats.csv` complete, tableau attendu/obtenu dans docs/EVALUATION.md.
- CORRECTION dans `clients-reels/resultats.csv` : la ligne Zeek / client Python
  handshake / avec politique indiquait VERSION_PROTOCOLE_OBSOLETE=4 ; la mesure
  donne 3 (erreur de recopie en v1.4, remesuree).
- Nouvelles empreintes SHA-256.

## v1.4 (2026-11-02)

- Ajout du dossier `clients-reels/` (M7.1) : sessions MCP produites par de VRAIS
  clients officiels, et non plus forgees par nous. Clients figes : SDK
  TypeScript `@modelcontextprotocol/sdk` 1.23.0 et SDK Python `mcp` 2.3.0.
  Cibles : dnsrebind vulnerable (serveur TS 1.23.0) et mcp-pinot 3.0.1 (Python).
  Trois captures (`dnsrebind-vuln.pcap`, `pinot-vuln.pcap`,
  `dnsrebind-vuln-python.pcap`), leurs journaux Zeek, et `resultats.csv`.
- Resultat (code de detection GELE, score A) : un vrai client officiel face a
  un serveur vulnerable declenche AUTH_ABSENTE, INVENTAIRE_OUTILS_EXPOSE et
  (politique chargee) VERSION_PROTOCOLE_OBSOLETE, sur deux implementations
  clientes et deux stacks serveur. Faux positif REBINDING_DNS sans politique
  (nom DNS interne, scenario L08), neutralise par la politique. Voir
  `clients-reels/README.md` et `docs/EVALUATION.md` partie 4.
- Limite : les flux d'attaque (Host usurpe, desync) et la revision 2026-07-28
  restent forges (aucun vrai client ne les produit). MCP Inspector CLI 0.14.1
  non applicable (ne gere pas le transport Streamable HTTP).
- Nouvelles empreintes SHA-256.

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
