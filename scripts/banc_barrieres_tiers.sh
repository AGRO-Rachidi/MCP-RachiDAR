#!/usr/bin/env bash
# =============================================================================
# MCP-SENTINEL, 9B.4 (seconde partie) : ordre des barrières d'un serveur TIERS.
#
# Parmi les dix serveurs tiers de M9.6, un seul exige un jeton : s03
# (@aventurevc/mcp-server 0.8.408, Apache-2.0), qui répondait 401 Bearer. C'est
# le seul qui puisse montrer si un serveur tiers lit le contenu AVANT de vérifier
# le jeton (les neuf autres sont ouverts : aucune barrière d'authentification).
#
# Relancé depuis son installation de M9.6 (mesures/m9.6/installations/s03), avec
# les mêmes protections (aucune capacité, pas d'élévation, installation en
# lecture seule, utilisateur non privilégié) et SANS AUCUN RÉSEAU (--network
# none) : il n'écoute que sur sa boucle locale, on lui parle depuis son propre
# espace réseau. Mêmes cas que scripts/banc_ordre_barrieres.sh (C1 à C5).
# Trafic GÉNÉRÉ PAR NOUS vers un logiciel écrit par d'autres.
# Usage : bash scripts/banc_barrieres_tiers.sh   (sortie : mesures/9b4/tiers_s03/)
# =============================================================================
set -u
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT"
M="$ROOT/mesures/9b4/tiers_s03"
INST="$ROOT/mesures/m9.6/installations/s03"
IMG_NODE="sentinel-ts-2026:2.4.0"            # image du banc M9.6 (Node.js 22.20.0)
IMG_CURL="curlimages/curl:8.10.1"
IMG_CAPTURE="mcp-sentinel-capture:4.99.4"
SRV="b9b4-s03"; CAP="b9b4-capture"; PORT=3333
PY="$HOME/anaconda3/bin/python"

nettoyer() {
    docker stop -t 2 "$CAP" >/dev/null 2>&1
    docker rm -f "$SRV" >/dev/null 2>&1
    docker run --rm -v "$M":/d alpine:3.20.3 chown -R "$(id -u):$(id -g)" /d >/dev/null 2>&1
}
trap nettoyer EXIT
ko=$(awk '/MemAvailable/{print $2}' /proc/meminfo)
[ "$ko" -lt 1048576 ] && { echo "[ARRET] memoire < 1 Go" >&2; exit 2; }
rm -rf "$M" && mkdir -p "$M/pcap" && chmod 777 "$M/pcap"
: > "$M/essais.jsonl"

echo "[1/3] s03, sans réseau, protections du banc M9.6"
docker run -d --name "$SRV" --network none --memory 512m --cap-drop ALL \
    --security-opt no-new-privileges --user "$(id -u):$(id -g)" -v "$INST":/i:ro -w /tmp \
    -e MCP_TRANSPORT_TYPE=http -e MCP_TRANSPORT=streamable-http -e TRANSPORT=streamable-http \
    -e HOME=/tmp -e NO_COLOR=1 -e PORT=$PORT -e MCP_HTTP_PORT=$PORT \
    --entrypoint node "$IMG_NODE" /i/node_modules/@aventurevc/mcp-server/dist/mcp-server/index.js >/dev/null
for _ in $(seq 1 30); do
    docker run --rm --network "container:$SRV" "$IMG_CURL" -s -o /dev/null -m 2 \
        "http://127.0.0.1:$PORT/" && break
    sleep 2
done
docker run -d --rm --init --name "$CAP" --network "container:$SRV" -v "$M/pcap":/p \
    --entrypoint tcpdump "$IMG_CAPTURE" -i lo -U -s 0 -w /p/s03.pcap "tcp port $PORT" >/dev/null
sleep 2

INIT='{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-11-25","capabilities":{},"clientInfo":{"name":"banc-barrieres","version":"0"}}}'
essai() {   # $1 cas, $2 Host, $3 corps, puis en-têtes supplémentaires
    local cas="$1" hote="$2" corps="$3"; shift 3
    local code
    code=$(docker run --rm --network "container:$SRV" "$IMG_CURL" -s -o /dev/null \
        -w '%{http_code}' -m 10 -X POST "http://127.0.0.1:$PORT/mcp" -H "Host: $hote" \
        -H "Content-Type: application/json" -H "Accept: application/json, text/event-stream" \
        "$@" --data-raw "$corps")
    printf '{"serveur":"s03","cas":"%s","code":%s}\n' "$cas" "${code:-0}" | tee -a "$M/essais.jsonl"
}
echo "[2/3] Cas C1 à C5 (tous sans jeton)"
essai C1 "127.0.0.1:$PORT" "$INIT"
essai C2 "evil.attacker.example:$PORT" "$INIT"
essai C3 "127.0.0.1:$PORT" '{"jsonrpc":"2.0","id":3,"method":"initialize",'
essai C4 "127.0.0.1:$PORT" '{"bonjour":"pas du JSON-RPC"}'
essai C5 "127.0.0.1:$PORT" "$INIT" -H "MCP-Protocol-Version: 1999-01-01"
sleep 2
docker logs "$SRV" > "$M/journal_s03.txt" 2>&1
nettoyer
trap - EXIT

echo "[3/3] Ce qu'en concluent NOS sondes (sonde PCAP + constats)"
"$PY" - "$M" <<'EOF'
import io, json, sys, contextlib
sys.path.insert(0, "analyzer")
import mcp_fingerprint as m, constats as k
d = sys.argv[1]
with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
    ev = m.analyser_pcap(f"{d}/pcap/s03.pcap")["alertes"]
for e in ev:
    c = k.classer(e)
    print(f"{e['type']:22} {e.get('resultat'):10} {e.get('code_http')} -> {c[0] if c else '-'} {c[1] if c else ''}")
print("constats :", [(c["categorie"], c["probleme"]) for c in k.construire(ev)])
json.dump(ev, open(f"{d}/evenements.json", "w"), ensure_ascii=False, indent=1, default=str)
EOF
echo "[FIN] sorties dans $M"
