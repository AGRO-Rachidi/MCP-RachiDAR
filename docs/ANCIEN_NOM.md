# Où l'ancien nom « sentinel » subsiste, et pourquoi

Le projet s'appelait MCP-SENTINEL jusqu'au 2026-12-11. Recherche :
`git grep -iIl sentinel`, sans tenir compte des majuscules.

**Zéro occurrence** dans l'article (texte, bibliographie, PDF), dans les noms de fichiers et
dans les noms d'étiquettes Git. L'article n'a pas de figure en fichier image.

| Ce qui reste | Où | Pourquoi on le garde |
|---|---|---|
| Captures et journaux bruts | `datasets/`, `tests/fixtures/`, `docs/*/` (PCAP, JSON, JSONL, CSV, LOG, TXT, sorties en Markdown) | preuves : les modifier falsifierait les mesures et casserait les empreintes SHA-256 |
| Gabarit de la démonstration | `docs/demo/` | état de l'interface le jour de la démonstration |
| Journal de recherche | `docs/JOURNAL.md` | document daté |
| Conteneurs, images et réseau du laboratoire (`sentinel-target-...`, `mcp-sentinel-net`, `mcp-sentinel-capture`) | `docker-compose.yml`, `scripts/`, `targets/`, `proxy/`, `policy/mcp_autorises.yml`, `dashboard/config.py`, documentation qui les cite (dont `README.fr.md`) | ces noms figurent dans les captures (en-tête Host) : les changer empêcherait de refaire les expériences à l'identique |
| Tests qui rejouent ces captures | `tests/` | même raison |
| « format sentinelle » | `analyzer/mcp_common.py`, `docs/DESYNC.md`, `tests/test_protocole_2026.py` | mot courant, sans rapport : marqueur Base64 de la spécification MCP |
| Contenu des anciennes versions et anciens messages de commit | historique Git | l'historique n'est pas réécrit pour un nom |
