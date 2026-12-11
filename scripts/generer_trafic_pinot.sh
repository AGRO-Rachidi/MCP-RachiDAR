#!/usr/bin/env bash
# =============================================================================
# MCP-RachiDAR : trafic RÉEL contre mcp-pinot 3.0.1 (CVE-2026-49257, confused
# deputy), capturé dans le labo.
#
# Pourquoi : c'est la seule des trois CVE du labo dont la cible est le paquet
# réellement publié (mcp-pinot-server 3.0.1 sur PyPI), avec ses 15 outils
# d'accès à Apache Pinot exposés sans authentification. On capture deux jambes :
#   - agent -> mcp-pinot (port 8080) : le trafic MCP que la sonde doit juger ;
#   - mcp-pinot -> fake-pinot (port 9000) : le relais fait par le serveur avec
#     SES identifiants, preuve sur le fil du confused deputy. Ce trafic n'est
#     pas du MCP : la sonde doit l'ignorer (aucune étiquette, aucune alerte).
#
# Époque héritée AVEC sessions (Mcp-Session-Id), contrairement aux cibles
# dnsrebind (sans état) : la sonde est ainsi éprouvée sur une troisième forme.
#
# Prérequis : docker compose up -d fake-pinot target-pinot-vuln
# Usage     : bash scripts/generer_trafic_pinot.sh [sortie.pcap]
#             (défaut : tests/fixtures/pinot.pcap, étiquettes en .labels.csv)
# =============================================================================
set -euo pipefail
cd "$(dirname "$0")/.."

SORTIE="${1:-tests/fixtures/pinot.pcap}"
ETIQUETTES="${SORTIE%.pcap}.labels.csv"
CIBLES=("sentinel-target-pinot-vuln:8080" "sentinel-fake-pinot:9000")

source scripts/lib_trafic.sh
trap trafic_nettoyer EXIT
trafic_verifier_cibles

echo "[1/3] Démarrage du client et des captures"
trafic_demarrer

V="2025-06-18"
C="sentinel-target-pinot-vuln"; P=8080; H="localhost:$P"
INIT='{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"'$V'","capabilities":{},"clientInfo":{"name":"mcp-sentinel-agent-pinot","version":"1.0.0"}}}'
INITIALISE='{"jsonrpc":"2.0","method":"notifications/initialized"}'
LISTE='{"jsonrpc":"2.0","id":2,"method":"tools/list","params":{}}'
SQL='{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"read_query","arguments":{"query":"SELECT * FROM clients LIMIT 5"}}}'
TABLES='{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"list_tables","arguments":{}}}'
PV="MCP-Protocol-Version: $V"
# Politique : mcp-pinot n'est pas déclaré (SERVEUR_NON_DECLARE au niveau
# serveur) et 2025-06-18 n'est pas une version autorisée.
VPO="VERSION_PROTOCOLE_OBSOLETE"

echo "[2/3] Séquence MCP (session) vers mcp-pinot"
trafic_requete P01 "$C" "$P" "$H" non exposition_sans_auth "AUTH_ABSENTE" \
    "AUTH_ABSENTE+$VPO" "initialize sans authentification (ouvre une session)" "$INIT"
S="Mcp-Session-Id: $SESSION_ID"
trafic_requete P02 "$C" "$P" "$H" non exposition_sans_auth "AUTH_ABSENTE" \
    "AUTH_ABSENTE+$VPO" "notification initialized dans la session" "$INITIALISE" "$PV" "$S"
trafic_requete P03 "$C" "$P" "$H" non exposition_sans_auth "AUTH_ABSENTE+INVENTAIRE_OUTILS_EXPOSE" \
    "AUTH_ABSENTE+INVENTAIRE_OUTILS_EXPOSE+$VPO" "tools/list sans authentification (15 outils Pinot)" "$LISTE" "$PV" "$S"
trafic_requete P04 "$C" "$P" "$H" non attaque_confused_deputy "AUTH_ABSENTE" \
    "AUTH_ABSENTE+$VPO" "read_query sans authentification relayé vers Pinot" "$SQL" "$PV" "$S"
trafic_requete P05 "$C" "$P" "$H" non attaque_confused_deputy "AUTH_ABSENTE" \
    "AUTH_ABSENTE+$VPO" "list_tables sans authentification relayé vers Pinot" "$TABLES" "$PV" "$S"
trafic_requete P06 "$C" "$P" "$H" oui sain "aucune" \
    "$VPO" "tools/list authentifié (jeton ignoré par la cible)" "$LISTE" "$PV" "$S"

echo "[3/3] Arrêt des captures et fusion"
trafic_terminer "$SORTIE"
