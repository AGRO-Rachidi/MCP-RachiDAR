#!/usr/bin/env bash
# =============================================================================
# MCP-RachiDAR : capture d'une session produite par un VRAI client MCP Python
# (SDK officiel "mcp", M7.1). Seconde implementation independante du client TS
# (scripts/capturer_clients_reels.sh). Meme but, meme portee honnete : session
# LEGITIME (initialize + tools/list + tools/call) vers une cible du lab, pour
# evaluer les sondes sur du trafic non forge par nous. Aucun code offensif.
# Ne touche a aucun code de detection (gele).
#
# Le SDK "mcp" est installe une fois dans un repertoire cible monte (/site),
# hors versionnement. Usage :
#   bash scripts/capturer_clients_reels_py.sh <service> <cible> <port> <outil> <arg> <sortie.pcap> <dir-site>
# =============================================================================
set -uo pipefail
cd "$(dirname "$0")/.."

SERVICE="${1:?service docker-compose}"
CIBLE="${2:?conteneur cible}"
PORT="${3:?port}"
OUTIL="${4:-echo}"
ARG="${5:-message}"
SORTIE="${6:?pcap de sortie}"
SITE="${7:?repertoire ou le SDK mcp est installe (monte en /site)}"

IMAGE_PY="python:3.12.11-slim"
IMAGE_CAPTURE="mcp-sentinel-capture:4.99.4"
RESEAU="mcp-sentinel-net"
CLIENT="sentinel-client-reel-py"
CLIDIR="$(pwd)/scripts/client-reel-py"
TMP="$(mktemp -d)"
trap 'docker stop -t 3 capture-reel-py "$CLIENT" >/dev/null 2>&1 || true; rm -rf "$TMP"' EXIT

dispo_ko=$(awk '/MemAvailable/{print $2}' /proc/meminfo)
[ "$dispo_ko" -lt 1048576 ] && { echo "[ARRET] memoire < 1 Go" >&2; exit 2; }

mkdir -p "$(dirname "$SORTIE")"
echo "[1/4] Demarrage de la cible : $SERVICE"
docker compose up -d "$SERVICE" >/dev/null 2>&1

echo "[2/4] Client Python reel attache au reseau $RESEAU"
docker run -d --rm --name "$CLIENT" --network "$RESEAU" \
    -v "$CLIDIR":/app -v "$SITE":/site -e PYTHONPATH=/site -w /app \
    --entrypoint sleep "$IMAGE_PY" 300 >/dev/null

for _ in $(seq 1 60); do
    if docker exec "$CLIENT" python -c "
import socket,sys
s=socket.socket(); s.settimeout(2)
try: s.connect(('$CIBLE',$PORT)); s.close(); sys.exit(0)
except Exception: sys.exit(1)" 2>/dev/null; then break; fi
    sleep 2
done

echo "[3/4] Capture sur l'espace reseau de la cible (tcp port $PORT)"
docker run --rm --init --name capture-reel-py --network "container:$CIBLE" \
    "$IMAGE_CAPTURE" -i eth0 -U -s 0 -w - "tcp port $PORT" \
    > "$TMP/c.pcap" 2>"$TMP/c.err" &
for _ in $(seq 1 60); do grep -q "listening on" "$TMP/c.err" 2>/dev/null && break; sleep 0.5; done
sleep 1

echo "[4/4] Session MCP reelle (client Python)"
# CLIENT_PY permet de choisir le pilote : client.py (handshake, defaut) ou
# client_moderne.py (API haut niveau mcp.Client mode=auto, revision 2026-07-28).
PILOTE="${CLIENT_PY:-client.py}"
docker exec "$CLIENT" python "$PILOTE" "http://$CIBLE:$PORT/mcp" "$OUTIL" "$ARG" || true

sleep 2
docker stop -t 3 capture-reel-py >/dev/null 2>&1 || true
cp "$TMP/c.pcap" "$SORTIE"
echo "[OK] capture ecrite : $SORTIE ($(stat -c%s "$SORTIE" 2>/dev/null) octets)"
