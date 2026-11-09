#!/usr/bin/env bash
# =============================================================================
# MCP-SENTINEL : sessions MCP CHIFFRÉES pour le classifieur de M9.4.
#
# Même infrastructure que scripts/banc_proxy.sh (cible target-mcp-2026 derrière
# nginx 1.27.3 qui termine le TLS), mais le client joue N sessions tirées au
# hasard (scripts/generer_sessions_mcp.py, graine fixée). Seul le segment
# CHIFFRÉ (client <-> proxy, port 443) est capturé : c'est ce que verrait une
# sonde sans point de terminaison TLS. Zeek en tire conn.log et ssl.log.
#
# Usage : GRAINE=1 N=60 SORTIE=mesures/m9.4/appr [OUTIL=lire_capteur] bash scripts/banc_sessions_tls.sh
# =============================================================================
set -u
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT"
GRAINE="${GRAINE:?}"; N="${N:?}"; SORTIE_REL="${SORTIE:?}"; OUTIL="${OUTIL:-echo}"
M="$ROOT/$SORTIE_REL"
RESEAU="mcp-sentinel-net"
IMG_PY="python:3.12.11-slim"
IMG_CAPTURE="mcp-sentinel-capture:4.99.4"
PROXY="sentinel-proxy-mcp"
CLIENT="sentinel-client-sessions"
NOM_PUBLIC="mcp-2026.lab"

nettoyer() {
    docker stop -t 2 capture-sessions "$CLIENT" >/dev/null 2>&1
    docker stop -t 5 "$PROXY" >/dev/null 2>&1
    docker stop -t 3 sentinel-target-mcp-2026 >/dev/null 2>&1
    docker run --rm -v "$M":/d alpine:3.20.3 chown -R "$(id -u):$(id -g)" /d >/dev/null 2>&1
}
trap nettoyer EXIT
ko=$(awk '/MemAvailable/{print $2}' /proc/meminfo)
[ "$ko" -lt 1048576 ] && { echo "[ARRET] memoire < 1 Go" >&2; exit 2; }

rm -rf "$M" && mkdir -p "$M"/{certs,logs,pcap,zeek}
chmod 777 "$M/logs" "$M/pcap"
docker run --rm --user "$(id -u):$(id -g)" -v "$M/certs":/c "$IMG_PY" \
    openssl req -x509 -newkey rsa:2048 -nodes -days 30 -subj "/CN=$NOM_PUBLIC" \
    -addext "subjectAltName=DNS:$NOM_PUBLIC" -keyout /c/lab.key -out /c/lab.crt >/dev/null 2>&1
chmod 644 "$M/certs/lab.key"

docker compose up -d target-mcp-2026 2>&1 | grep -i error && exit 4
for _ in $(seq 1 15); do
    docker run --rm --network "$RESEAU" "$IMG_PY" python -c \
      "import socket;socket.create_connection(('sentinel-target-mcp-2026',6400),timeout=2)" \
      >/dev/null 2>&1 && break
    sleep 2
done
docker run -d --rm --name "$PROXY" --network "$RESEAU" --ip 172.20.30.20 \
    --network-alias "$NOM_PUBLIC" -v "$ROOT/proxy/nginx/nginx.conf":/etc/nginx/nginx.conf:ro \
    -v "$M/certs":/etc/nginx/certs:ro -v "$M/logs":/var/log/nginx nginx:1.27.3-alpine >/dev/null
sleep 4
docker run -d --rm --init --name capture-sessions --network "container:$PROXY" \
    -v "$M/pcap":/p --entrypoint tcpdump "$IMG_CAPTURE" -i eth0 -U -s 0 \
    -w /p/tls.pcap "tcp port 443" >/dev/null
sleep 3
echo "[sessions] graine $GRAINE, $N sessions, outil $OUTIL"
docker run --rm --name "$CLIENT" --network "$RESEAU" --ip 172.20.30.251 \
    -v "$ROOT/scripts":/s:ro -v "$ROOT/mesures/py-site":/site:ro -v "$M/certs":/certs:ro \
    -v "$M":/sortie -e PYTHONPATH=/site -e SSL_CERT_FILE=/certs/lab.crt -w /s "$IMG_PY" \
    python generer_sessions_mcp.py "https://$NOM_PUBLIC/mcp" "$GRAINE" "$N" /sortie/sessions.jsonl "$OUTIL"
sleep 2
nettoyer
trap - EXIT
docker run --rm --user "$(id -u):$(id -g)" -v "$ROOT:/data:ro" -v "$M/zeek:/out" -w /out \
    zeek/zeek:9.0.0 zeek -C -r "/data/$SORTIE_REL/pcap/tls.pcap" LogAscii::use_json=T \
    >/dev/null 2>&1
echo "[FIN] $(grep -c '"ok"' "$M/sessions.jsonl") sessions réussies sur $N ; \
$(grep -c '"ssl"' "$M/zeek/conn.log") flux TLS dans conn.log"
