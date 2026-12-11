# Fixtures Zeek

## Journaux RÉELS (produits par Zeek, pas écrits à la main)

Produits le 2026-10-24 par `scripts/generer_logs_zeek.sh` : Zeek 9.0.0
(image officielle `zeek/zeek:9.0.0`) lit la capture réelle
`tests/fixtures/demo-mcp.pcap` (16 flux TCP, voir `../README.md`).

| Fichier | Zeek | Format | Rôle |
|---------|------|--------|------|
| `http_standard.log` | sans paquet | JSON | ce dont dispose un SOC avec un Zeek par défaut |
| `http.log` | + zeek-mcp-rachidar | JSON | journal enrichi (auth_present, en-têtes MCP, méthode du corps) |
| `http.tsv.log` | + zeek-mcp-rachidar | TSV | même contenu au format par défaut de Zeek |
| `conn.log` | + zeek-mcp-rachidar | JSON | connexions TCP (contrôle : 16 flux) |

Aucun de ces fichiers ne contient de valeur d'en-tête d'authentification
(vérifié par `tests/test_zeek_parser.py`).

## Journaux SYNTHÉTIQUES (forgés à la main, cas limite)

`http_synthetique.json.log` et `http_synthetique.tsv.log` : anciennes
fixtures de la mission 1, écrites à la main. Elles ne sont PAS produites par
Zeek. Conservées pour un cas limite : un http.log minimal, sans les colonnes
optionnelles, que le parser doit lire sans erreur.
