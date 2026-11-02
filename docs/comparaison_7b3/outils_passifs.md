## Par outil (4 captures, 48 flux étiquetés, avec politique)

| Outil | Alertes émises | VP (types) | FP (types) | FN (types) | Alertes de niveau serveur | Temps (s) | Pic mémoire (Mo) |
|---|---|---|---|---|---|---|---|
| Suricata + ET Open | 0 | 0 | 0 | 65 | 0 | 169.6 | 633 |
| Zeek sans paquet | 13 | 4 | 1 | 61 | 8 | 28.1 | 139 |
| MCP-SENTINEL Zeek + paquet | 74 | 65 | 1 | 0 | 8 | 27.2 | 96 |
| MCP-SENTINEL PCAP | 74 | 65 | 1 | 0 | 8 | 4.1 | 80 |

## Par outil et par cible (VP / FP / FN, en types d'alerte par flux)

| Cible | Flux | Suricata + ET Open | Zeek sans paquet | MCP-SENTINEL Zeek + paquet | MCP-SENTINEL PCAP |
|---|---|---|---|---|---|
| sentinel-target-dnsrebind-patched | 8 | 0 / 0 / 14 | 1 / 1 / 13 | 14 / 1 / 0 | 14 / 1 / 0 |
| sentinel-target-dnsrebind-vuln | 8 | 0 / 0 / 14 | 1 / 0 / 13 | 14 / 0 / 0 | 14 / 0 / 0 |
| sentinel-target-inspector-patched | 4 | 0 / 0 / 5 | 0 / 0 / 5 | 5 / 0 / 0 | 5 / 0 / 0 |
| sentinel-target-inspector-vuln | 4 | 0 / 0 / 5 | 0 / 0 / 5 | 5 / 0 / 0 | 5 / 0 / 0 |
| sentinel-target-mcp-2026 | 9 | 0 / 0 / 8 | 1 / 0 / 7 | 8 / 0 / 0 | 8 / 0 / 0 |
| sentinel-target-mcp-2026-nonconforme | 9 | 0 / 0 / 7 | 1 / 0 / 6 | 7 / 0 / 0 | 7 / 0 / 0 |
| sentinel-target-pinot-vuln | 6 | 0 / 0 / 12 | 0 / 0 / 12 | 12 / 0 / 0 | 12 / 0 / 0 |
