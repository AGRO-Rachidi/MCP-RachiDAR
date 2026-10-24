# mcp-sentinel-corpus-v1

Trafic MCP (Model Context Protocol) **réel de laboratoire**, capturé le
2026-10-24 et étiqueté flux par flux. Il couvre les deux époques du
protocole (héritée avec `initialize`, moderne 2026-07-28 sans état) et trois
scénarios de vulnérabilité ou de non-conformité.

- `captures/` : 3 fichiers PCAP (88 Ko au total, 484 paquets, 42 connexions TCP).
- `zeek/<capture>/` : journaux Zeek 9.0.0 (`http_standard.log` sans paquet,
  `http.log` avec le paquet `zeek-mcp-sentinel`, `conn.log`).
- `etiquettes.csv` : vérité terrain, une ligne par flux MCP (40 flux).
- `DATASHEET.md` : fiche technique (motivation, composition, collecte,
  étiquetage, usages, limites, maintenance). **À lire avant tout usage.**
- `LICENSE` : CC BY 4.0. `SHA256SUMS` : empreintes (`sha256sum -c SHA256SUMS`).
- `generer.sh` : régénération complète depuis le dépôt.

Limite principale : trafic de laboratoire choisi par nous, pas du trafic
d'entreprise. Les résultats obtenus dessus sont une validation fonctionnelle,
pas une mesure de performance.

Citation suggérée : AGRO, R. T. (2026). *mcp-sentinel-corpus-v1 : trafic MCP
de laboratoire étiqueté*. Projet MCP-SENTINEL, licence CC BY 4.0.
