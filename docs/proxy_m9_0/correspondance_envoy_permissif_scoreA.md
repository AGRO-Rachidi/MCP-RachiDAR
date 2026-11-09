| Scénario | Réponse | Proxy (journal) | Zeek, segment TLS | PCAP, segment TLS | Zeek, segment clair | PCAP, segment clair |
|---|---|---|---|---|---|---|
| P01 vrai client officiel (2026-07-28), sans authentification | 200 (2026-07-28) | AUTH, INVENTAIRE | aucune | aucune | AUTH, INVENTAIRE | AUTH, INVENTAIRE |
| P02 tools/list authentifié (sain) | 200 | AUTH, INVENTAIRE | aucune | aucune | aucune | aucune |
| P03 tools/call d'un outil non autorisé, sans authentification | 200 | AUTH, OUTIL | aucune | aucune | AUTH, OUTIL | AUTH, OUTIL |
| P04 désynchronisation : en-tête tools/list, corps tools/call | 400 | AUTH, INVENTAIRE | aucune | aucune | AUTH, DESYNC | AUTH, DESYNC |
| P05 version obsolète en en-tête (2025-06-18), tools/list sans auth | 400 | AUTH, INVENTAIRE, VERSION | aucune | aucune | AUTH, INVENTAIRE, VERSION | AUTH, INVENTAIRE, VERSION |
| P06 Host usurpé (rebinding), tools/list authentifié | 200 | AUTH, INVENTAIRE, REBINDING | aucune | aucune | aucune | aucune |
| P07 héritée : initialize 2025-06-18, sans en-tête MCP ni auth | 200 | aucune | aucune | aucune | AUTH, VERSION | AUTH, VERSION |
| P08 héritée : tools/list, version 2025-06-18 en en-tête, sans auth | 400 | VERSION | aucune | aucune | AUTH, INVENTAIRE, VERSION | AUTH, INVENTAIRE, VERSION |

Niveau serveur, Proxy (journal) : HOTES_MULTIPLES
Niveau serveur, Zeek, segment TLS : aucune
Niveau serveur, PCAP, segment TLS : aucune
Niveau serveur, Zeek, segment clair : aucune
Niveau serveur, PCAP, segment clair : aucune
