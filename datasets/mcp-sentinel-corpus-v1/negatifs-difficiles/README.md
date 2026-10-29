# Négatifs difficiles (M5.2)

Ce dossier contient des captures de trafic de VRAIS logiciels tiers qui parlent
JSON, voire JSON-RPC 2.0, en clair sur HTTP, mais qui NE SONT PAS des serveurs
MCP. Ils servent à mesurer les faux positifs de la sonde sur le cas le plus
piégeux : une enveloppe identique à celle de MCP (JSON-RPC 2.0) sans être du
MCP. Si la sonde ne reconnaissait MCP que par « c'est du JSON-RPC », elle
lèverait ici des alertes.

Vérité terrain : AUCUN de ces services n'est un serveur MCP. Toute alerte MCP,
tout serveur MCP détecté serait donc un FAUX POSITIF.

## Provenance du trafic

Trafic GÉNÉRÉ PAR NOUS (requêtes rejouées par `scripts/capturer_negatif_json.sh`)
contre des logiciels tiers exécutés localement sur le réseau `mcp-sentinel-net`.
Les captures sont donc notre propre trafic ; aucune donnée tierce protégée n'y
figure. À distinguer du trafic tiers de la partie M4.4 (capture CTU, non
versionnée), qui, lui, n'a pas été produit par nous.

## Logiciels (images figées, vérifiées le 2026-10-29)

| Service | Image Docker (digest) | Licence | Nature du trafic |
|---------|-----------------------|---------|------------------|
| geth (go-ethereum) | `ethereum/client-go:v1.13.15` (`sha256:f7923f04a33f23e6be427ec527912ff9b7cc49ba9e2290885e3bb83f0c142dba`) | GPL-3.0 / LGPL-3.0 | JSON-RPC 2.0 sur HTTP POST (eth_*, net_*, web3_*), y compris un lot (batch) |
| rqlite | `rqlite/rqlite:8.26.7` (`sha256:48f66efdb2ee9635cfe0ba851e4fa2981e6483410e4247d75a6f9c885dd996b5`) | MIT | JSON sur HTTP (POST /db/execute, /db/query ; GET /status, /readyz) |
| CouchDB | `couchdb:3.3.3` (`sha256:307a3f5276f64c0db28f226b7b5c180b8f2c851afa681cfb4fbb1b1fe7fd5587`) | Apache-2.0 | JSON sur HTTP REST (GET /, PUT /db, POST /db, POST /db/_find, GET /_all_dbs) |

Les images ne sont pas redistribuées ; seuls les scripts, les empreintes et les
captures que nous avons produites le sont.

## Fichiers

- `negatif-geth.pcap`, `negatif-rqlite.pcap`, `negatif-couchdb.pcap` : captures.
- `resultats.csv` : pour chaque capture, le nombre de requêtes, les serveurs MCP
  détectés (0) et les alertes des deux sondes (0).

## Résultat (2026-10-29)

Mesuré par les deux sondes (PCAP `mcp_fingerprint.py` et Zeek `zeek_parser.py`
sur un `http.log` du paquet `zeek-mcp-sentinel`), avec la politique :

| Service | Requêtes | Serveurs MCP détectés | Alertes PCAP | Alertes Zeek |
|---------|----------|-----------------------|--------------|--------------|
| geth | 8 (JSON-RPC 2.0) | 0 | 0 | 0 |
| rqlite | 5 | 0 | 0 | 0 |
| CouchDB | 5 | 0 | 0 | 0 |

Zéro faux positif. La sonde reconnaît MCP par ses MÉTHODES (`initialize`,
`tools/list`, `tools/call`, ...) et ses en-têtes propres, pas par la seule
présence d'une enveloppe JSON-RPC 2.0 : le trafic `eth_*` de geth, bien que
JSON-RPC 2.0, n'est pas pris pour du MCP.

Reproduire : `bash scripts/capturer_negatif_json.sh <geth|couchdb|rqlite>`.
Analyse dans `docs/EVALUATION.md`, partie 3.
