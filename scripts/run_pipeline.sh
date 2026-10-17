#!/usr/bin/env bash
# =============================================================================
# MCP-SENTINEL : chaîne complète de traitement, de la capture au dashboard.
#
# Pourquoi ce script : rejouer la chaîne des couches 2 à 5 dans le bon ordre,
# de façon reproductible et commentée, sur un PCAP donné (par défaut la fixture
# de démonstration).
#
# Usage :
#   bash scripts/run_pipeline.sh [chemin.pcap]
#
# Prérequis selon les étapes :
#   - Étapes 1 et 2 (analyse + validation) : Python + scapy, aucune autre dép.
#   - Étape 3 (Neo4j) : service neo4j démarré (docker compose up -d neo4j) et
#     fichier .env présent (mot de passe). Sautée automatiquement si injoignable.
#   - Étape 4 (dashboard) : Flask. Laissée en dernier, non bloquante.
#
# Sécurité : tout reste local (127.0.0.1). Rien n'est poussé ni exposé.
# =============================================================================
set -euo pipefail

cd "$(dirname "$0")/.."   # racine du dépôt

PCAP="${1:-tests/fixtures/demo-mcp.pcap}"
LOG_ALERTES="logs/mcp-sentinel.log"
LOG_GRAPHE="logs/mcp-graph.log"

echo "[1/4] Analyse du PCAP : $PCAP"
mkdir -p logs
python3 analyzer/mcp_fingerprint.py "$PCAP" \
    --logfile "$LOG_ALERTES" \
    --graphlog "$LOG_GRAPHE" \
    --output /tmp/mcp-sentinel-rapport.json
echo "      Alertes -> $LOG_ALERTES ; graphe -> $LOG_GRAPHE"

echo "[2/4] Validation fonctionnelle (corpus interne) + règles Sigma"
python3 tests/validation_detection.py || true
if command -v sigma >/dev/null 2>&1; then
    sigma check rules/sigma/*.yml
else
    echo "      sigma-cli absent : étape ignorée (voir requirements.txt)"
fi

echo "[3/4] Peuplement du graphe Neo4j (si le service répond)"
if python3 - <<'PY' 2>/dev/null
import os, socket
h, p = os.getenv("NEO4J_HOST", "localhost"), 7687
s = socket.socket(); s.settimeout(1)
raise SystemExit(0 if s.connect_ex((h, p)) == 0 else 1)
PY
then
    python3 analyzer/neo4j_peupler.py "$LOG_ALERTES" "$LOG_GRAPHE"
else
    echo "      Neo4j injoignable sur 7687 : étape sautée."
    echo "      Pour l'activer : docker compose up -d neo4j (puis relancer)."
fi

echo "[4/4] Dashboard"
echo "      Lancer manuellement : python3 dashboard/app.py"
echo "      Puis ouvrir http://127.0.0.1:5000"
echo "Terminé."
