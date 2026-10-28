# Journal des versions du corpus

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
