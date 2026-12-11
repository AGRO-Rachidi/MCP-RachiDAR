#!/usr/bin/env bash
# =============================================================================
# MCP-SENTINEL : chaîne complète de traitement, de la capture au dashboard.
#
# Pourquoi ce script : rejouer la chaîne des couches 2 à 5 dans le bon ordre,
# de façon reproductible et commentée, sur un PCAP donné (par défaut la fixture
# de démonstration).
#
# Usage :
#   bash scripts/run_pipeline.sh [chemin.pcap] [--politique fichier.yml]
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

POLITIQUE="policy/mcp_autorises.yml"
PCAP="tests/fixtures/demo-mcp.pcap"
while [ $# -gt 0 ]; do
    case "$1" in
        -p|--politique) POLITIQUE="${2:?--politique attend un fichier}"; shift 2 ;;
        *) PCAP="$1"; shift ;;
    esac
done
LOG_ALERTES="logs/mcp-sentinel.log"
LOG_GRAPHE="logs/mcp-graph.log"
# Interpréteur Python : surchargeable (PYTHON=~/anaconda3/bin/python ...) quand
# scapy n'est installé que dans un environnement particulier.
PY="${PYTHON:-python3}"

# Mot de passe Neo4j : lu dans .env (jamais dans le dépôt). "set -a" exporte
# les variables lues, pour que neo4j_peupler.py les trouve dans son
# environnement. Sans cela, il essaierait le mot de passe de repli.
if [ -f .env ]; then
    set -a; . ./.env; set +a
fi

echo "[1/4] Analyse du PCAP : $PCAP"
mkdir -p logs
# Les journaux repartent de zéro, pour que le graphe reflète cette analyse ; les
# précédents sont RANGÉS, plus écrasés (audit du 2026-12-10).
ARCHIVE="logs/archives/$(date +%Y-%m-%d_%Hh%Mm%Ss)"
for f in "$LOG_ALERTES" "$LOG_GRAPHE"; do
    if [ -s "$f" ]; then mkdir -p "$ARCHIVE" && cp "$f" "$ARCHIVE/"; fi
done
: > "$LOG_ALERTES"; : > "$LOG_GRAPHE"
"$PY" analyzer/mcp_fingerprint.py "$PCAP" \
    --logfile "$LOG_ALERTES" \
    --graphlog "$LOG_GRAPHE" \
    --politique "$POLITIQUE" \
    --output logs/mcp-sentinel-rapport.json
echo "      Événements bruts -> $LOG_ALERTES ; graphe -> $LOG_GRAPHE"
# M9.7 : les CONSTATS (un par serveur et problème, ou par poste client pour une
# intention malveillante refusée) sont ce que l'analyste, Wazuh et les règles
# Sigma (catégorie mcp-constat) consomment ; les événements bruts restent pour
# l'enquête.
LOG_CONSTATS="${LOG_CONSTATS:-logs/mcp-sentinel-constats.log}"
: > "$LOG_CONSTATS"
"$PY" analyzer/constats.py "$LOG_ALERTES" -g "$LOG_GRAPHE" -o "$LOG_CONSTATS"
echo "      Constats (état, réécrit à chaque passage) -> $LOG_CONSTATS"
# 9B.3 : ce que le SIEM (Wazuh) doit suivre, c'est ce journal d'ÉVÉNEMENTS en
# AJOUT SEUL (création, hausse de sévérité, clôture d'un constat), jamais
# l'instantané ci-dessus. L'état entre deux passages est gardé à côté.
LOG_EVT_CONSTATS="${LOG_EVT_CONSTATS:-logs/mcp-sentinel-constats-evenements.log}"
# Décision 4 : délai de clôture lu dans la politique (défaut 24 h).
DELAI_CLOTURE=$("$PY" -c "import sys; sys.path.insert(0, 'analyzer'); from politique import Politique; print(Politique.charger('$POLITIQUE').delai_cloture)")
"$PY" analyzer/transitions_constats.py "$LOG_CONSTATS" --etat logs/etat-constats.json \
    --sortie "$LOG_EVT_CONSTATS" --delai-cloture "$DELAI_CLOTURE"
echo "      Événements de constats pour le SIEM (ajout seul) -> $LOG_EVT_CONSTATS"

echo "[2/4] Validation fonctionnelle (corpus interne) + règles Sigma"
"$PY" tests/validation_detection.py || true
if command -v sigma >/dev/null 2>&1; then
    sigma check rules/sigma/*.yml
else
    echo "      sigma-cli absent : étape ignorée (voir requirements.txt)"
fi

echo "[3/4] Peuplement du graphe Neo4j (si le service répond)"
if "$PY" - <<'PY' 2>/dev/null
import os, socket
h, p = os.getenv("NEO4J_HOST", "localhost"), 7687
s = socket.socket(); s.settimeout(1)
raise SystemExit(0 if s.connect_ex((h, p)) == 0 else 1)
PY
then
    "$PY" analyzer/neo4j_peupler.py "$LOG_ALERTES" "$LOG_GRAPHE"
else
    echo "      Neo4j injoignable sur 7687 : étape sautée."
    echo "      Pour l'activer : docker compose up -d neo4j (puis relancer)."
fi

echo "[4/4] Dashboard"
echo "      M10.2 : créer d'abord un compte : python3 scripts/gerer_utilisateurs.py ajouter NOM analyste"
echo "      Pour l'action « isoler » : python3 dashboard/intermediaire_docker.py (seul accès à Docker)"
echo "      Lancer : python3 dashboard/app.py, puis ouvrir http://127.0.0.1:5000 (docs/SECURITE_TABLEAU_DE_BORD.md)"
echo "Terminé."
