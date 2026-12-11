#!/usr/bin/env bash
# =============================================================================
# Régénère mcp-rachidar-corpus-v1 depuis la racine du dépôt MCP-RachiDAR.
#
# Pourquoi un seul script : un relecteur doit pouvoir reproduire le corpus
# sans deviner l'ordre des étapes. Respecte la limite du labo : deux cibles
# au plus en même temps, arrêtées après usage.
#
# Les ports clients et horodatages changeront ; les alertes attendues non.
# Prérequis : Docker, images épinglées (voir DATASHEET.md, rubrique 3).
# =============================================================================
set -euo pipefail
cd "$(dirname "$0")/../.."     # racine du dépôt

docker build -q -t mcp-sentinel-capture:4.99.4 scripts/capture >/dev/null

docker compose up -d target-dnsrebind-vuln target-dnsrebind-patched
bash scripts/generer_trafic_demo.sh tests/fixtures/demo-mcp.pcap
docker compose stop target-dnsrebind-vuln target-dnsrebind-patched

docker compose up -d fake-pinot target-pinot-vuln
sleep 20   # mcp-pinot met plusieurs secondes à démarrer (uvicorn)
bash scripts/generer_trafic_pinot.sh tests/fixtures/pinot.pcap
docker compose stop target-pinot-vuln fake-pinot

docker compose up -d target-mcp-2026 target-mcp-2026-nonconforme
bash scripts/generer_trafic_2026.sh tests/fixtures/mcp-2026.pcap
docker compose stop target-mcp-2026 target-mcp-2026-nonconforme

# Copie des captures et étiquettes dans le corpus (empreintes à la fin).
python3 scripts/construire_corpus.py
D=datasets/mcp-rachidar-corpus-v1
for c in heritee-sans-etat heritee-session-pinot moderne-2026-07-28; do
    bash scripts/generer_logs_zeek.sh "$D/captures/$c.pcap" "$D/zeek/$c"
    rm -f "$D/zeek/$c/http.tsv.log"
done
bash scripts/generer_logs_zeek.sh   # fixtures Zeek des tests
python3 scripts/construire_corpus.py   # empreintes finales, journaux inclus
python3 scripts/evaluer_corpus.py
