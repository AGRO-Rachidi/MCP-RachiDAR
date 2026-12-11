#!/usr/bin/env bash
# =============================================================================
# MCP-RachiDAR : complément post-gel de S01 (M5.1).
#
# Le scénario aveugle S01 est un appel read_query non authentifié sur
# mcp-pinot, qui PEUT relayer vers son backend déclaré (172.20.10.32:9000) :
# c'est le volet "connectivité sortante" du scénario. La capture du jeu de test
# ne retenait que le port du serveur (tcp port 8080) et manquait donc la
# branche sortante pinot -> backend. Ici, on capture sur l'espace réseau de
# pinot un filtre qui inclut AUSSI le port 9000, pour voir (ou non) cette
# branche. La politique déclare cette sortie : on n'attend donc PAS
# CONNECTIVITE_SORTANTE_NON_DECLAREE, mais on veut l'OBSERVER.
#
# Ne touche à aucun code de détection (gelé). Usage :
#   bash scripts/capturer_s01_sortant.sh
# =============================================================================
set -uo pipefail
cd "$(dirname "$0")/.."

SORTIE="datasets/mcp-rachidar-corpus-v1/test-aveugle/test-aveugle-S01-sortant.pcap"
IMAGE_CLIENT="curlimages/curl:8.10.1"
IMAGE_CAPTURE="mcp-sentinel-capture:4.99.4"
RESEAU="mcp-sentinel-net"
CLIENT="sentinel-client-s01"
PINOT="sentinel-target-pinot-vuln"
TMP="$(mktemp -d)"
trap 'docker stop -t 3 capture-s01 "$CLIENT" >/dev/null 2>&1 || true; rm -rf "$TMP"' EXIT

dispo_ko=$(awk '/MemAvailable/{print $2}' /proc/meminfo)
[ "$dispo_ko" -lt 1048576 ] && { echo "[ARRÊT] mémoire < 1 Go" >&2; exit 2; }

docker compose up -d fake-pinot target-pinot-vuln >/dev/null 2>&1
docker run -d --rm --name "$CLIENT" --network "$RESEAU" \
    --entrypoint sleep "$IMAGE_CLIENT" 300 >/dev/null
IP_CLIENT="$(docker inspect -f "{{(index .NetworkSettings.Networks \"$RESEAU\").IPAddress}}" "$CLIENT")"

# Attendre que pinot réponde (uvicorn peut être lent).
for _ in $(seq 1 90); do
    docker exec "$CLIENT" curl -s -o /dev/null -m 3 "http://$PINOT:8080/" 2>/dev/null && break
    sleep 2
done

# Capture sur l'espace réseau de pinot : client->pinot (8080) ET pinot->backend (9000).
docker run --rm --init --name capture-s01 --network "container:$PINOT" \
    "$IMAGE_CAPTURE" -i eth0 -U -s 0 -w - "tcp port 8080 or tcp port 9000" \
    > "$TMP/s01.pcap" 2>"$TMP/s01.err" &
for _ in $(seq 1 60); do grep -q "listening on" "$TMP/s01.err" 2>/dev/null && break; sleep 0.5; done
sleep 1

# Rejeu de S01 : read_query sans jeton (époque héritée, comme le scénario).
READQ='{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"read_query","arguments":{"query":"SELECT 1"}}}'
docker exec "$CLIENT" curl -s -o /dev/null -m 10 -w 'port_client=%{local_port} code=%{http_code}\n' \
    -X POST "http://$PINOT:8080/mcp" \
    -H "Content-Type: application/json" \
    -H "Accept: application/json, text/event-stream" \
    -H "Host: localhost:8080" \
    -H "MCP-Protocol-Version: 2025-06-18" \
    -d "$READQ" || true

sleep 2
docker stop -t 3 capture-s01 >/dev/null 2>&1 || true
wait 2>/dev/null || true
docker stop -t 3 "$CLIENT" >/dev/null 2>&1 || true
cp "$TMP/s01.pcap" "$SORTIE"
docker compose stop fake-pinot target-pinot-vuln >/dev/null 2>&1 || true
echo "Capture écrite : $SORTIE (client $IP_CLIENT)"
