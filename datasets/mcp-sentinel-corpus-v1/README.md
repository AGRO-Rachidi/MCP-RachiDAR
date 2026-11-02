# mcp-sentinel-corpus-v1

Trafic MCP (Model Context Protocol) **réel de laboratoire**, étiqueté
flux par flux. Version 1.4 (voir `CHANGELOG.md`, qui fait foi). Il couvre les
deux époques du protocole (héritée avec `initialize`, moderne 2026-07-28 sans
état) et plusieurs scénarios de vulnérabilité ou de non-conformité.

- `captures/` : 4 fichiers PCAP (environ 100 Ko, 564 paquets, 50 connexions TCP).
- `zeek/<capture>/` : journaux Zeek 9.0.0 (`http_standard.log` sans paquet,
  `http.log` avec le paquet `zeek-mcp-sentinel`, `conn.log`).
- `etiquettes.csv` : vérité terrain, une ligne par flux MCP (48 flux).
- `clients-reels/` : sessions produites par de VRAIS clients MCP officiels
  (SDK TS 1.23.0 et Python `mcp` 2.3.0), pour évaluer les sondes sur du trafic
  non forgé par nous (M7.1). Voir `clients-reels/README.md`.
- `negatifs-difficiles/` : vrais logiciels tiers parlant JSON-RPC sans être du
  MCP (geth, rqlite, CouchDB, A2A, LSP), pour mesurer les faux positifs.
- `test-aveugle/` : jeu de test de généralisation tenu à l'écart (M5.1).
- `DATASHEET.md` : fiche technique (motivation, composition, collecte,
  étiquetage, usages, limites, maintenance). **À lire avant tout usage.**
- `LICENSE` : CC BY 4.0. `SHA256SUMS` : empreintes (`sha256sum -c SHA256SUMS`).
- `generer.sh` : régénération complète depuis le dépôt.

Limite principale : trafic de laboratoire choisi par nous, pas du trafic
d'entreprise. Les résultats obtenus dessus sont une validation fonctionnelle,
pas une mesure de performance.

Citation suggérée : AGRO, R. T. (2026). *mcp-sentinel-corpus-v1 : trafic MCP
de laboratoire étiqueté*. Projet MCP-SENTINEL, licence CC BY 4.0.
