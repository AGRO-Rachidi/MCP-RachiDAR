#!/usr/bin/env bash
# =============================================================================
# MCP-RachiDAR, 9B.2 : une RAFALE coupée par une frontière de fragment.
#
# Seuil de la démo (policy/mcp_autorises.yml) : 18 requêtes ou plus en 10 s par
# couple (poste, serveur). Une rafale RÉELLE de 30 requêtes en quelques secondes
# vers la cible mcp-2026 du labo est capturée et passée dans Zeek (paquet
# MCP-RachiDAR). Son http.log est ensuite REJOUÉ comme en direct, en deux
# fragments coupés au milieu (15 + 15 lignes), par la fonction de la démo :
#   A : traiter_fragment AVANT 9B.2 (lue telle quelle dans Git, commit 377c59d) ;
#   B : traiter_fragment avec la fenêtre glissante (scripts/lib_demo_pipeline.sh).
# Attendu : A ne voit jamais plus de 15 requêtes par fragment (aucune alerte) ;
# B voit les 30 dans le second fragment (une alerte FREQUENCE_ANORMALE).
# Trafic GÉNÉRÉ PAR NOUS. Usage : bash scripts/banc_rafale.sh
# Sortie : mesures/9b2/rafale/
# =============================================================================
set -u
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT"
M="$ROOT/mesures/9b2/rafale"
RESEAU="mcp-sentinel-net"
IMG_CURL="curlimages/curl:8.10.1"
IMG_CAPTURE="mcp-sentinel-capture:4.99.4"
CLIENT="sentinel-client-rafale"
PY="$HOME/anaconda3/bin/python"
N=30

nettoyer() {
    docker stop -t 2 capture-rafale "$CLIENT" >/dev/null 2>&1
    docker compose stop target-mcp-2026 >/dev/null 2>&1
    docker run --rm -v "$M":/d alpine:3.20.3 chown -R "$(id -u):$(id -g)" /d >/dev/null 2>&1
}
trap nettoyer EXIT
ko=$(awk '/MemAvailable/{print $2}' /proc/meminfo)
[ "$ko" -lt 1048576 ] && { echo "[ARRET] memoire < 1 Go" >&2; exit 2; }
rm -rf "$M" && mkdir -p "$M/pcap" "$M/zeek" && chmod 777 "$M/pcap" "$M/zeek"

echo "[1/4] Cible mcp-2026 et poste client capturé"
docker compose up -d target-mcp-2026 >/dev/null 2>&1
docker run -d --rm --name "$CLIENT" --network "$RESEAU" --ip 172.20.30.240 \
    --entrypoint sleep "$IMG_CURL" 300 >/dev/null
for _ in $(seq 1 30); do
    docker exec "$CLIENT" curl -s -o /dev/null -m 2 http://sentinel-target-mcp-2026:6400/ && break
    sleep 1
done
docker run -d --rm --init --name capture-rafale --network "container:$CLIENT" \
    -v "$M/pcap":/p --entrypoint tcpdump "$IMG_CAPTURE" -i eth0 -U -s 0 \
    -w /p/rafale.pcap 'tcp port 6400' >/dev/null
sleep 2

echo "[2/4] Rafale de $N requêtes tools/list (un seul conteneur, connexions successives)"
META='"_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28","io.modelcontextprotocol/clientInfo":{"name":"rafale","version":"1"},"io.modelcontextprotocol/clientCapabilities":{}}'
docker exec "$CLIENT" sh -c "for i in \$(seq 1 $N); do curl -s -o /dev/null -m 5 -X POST \
  http://sentinel-target-mcp-2026:6400/mcp -H 'Content-Type: application/json' \
  -H 'Accept: application/json, text/event-stream' -H 'MCP-Protocol-Version: 2026-07-28' \
  -H 'Mcp-Method: tools/list' \
  --data-raw '{\"jsonrpc\":\"2.0\",\"id\":'\$i',\"method\":\"tools/list\",\"params\":{$META}}'; done"
sleep 2
nettoyer
trap - EXIT

echo "[3/4] Zeek (paquet MCP-RachiDAR) sur la capture"
docker run --rm --user "$(id -u):$(id -g)" -v "$ROOT:/data:ro" -v "$M/zeek:/out" -w /out \
    zeek/zeek:9.0.0 zeek -C -r /data/mesures/9b2/rafale/pcap/rafale.pcap \
    /data/zeek-mcp-rachidar/scripts LogAscii::use_json=T >/dev/null 2>&1
L=$(grep -c . "$M/zeek/http.log")
echo "    http.log : $L lignes ; durée de la rafale : $("$PY" -c "
import json; t=[json.loads(l)['ts'] for l in open('$M/zeek/http.log')]; print(round(max(t)-min(t),2),'s')")"

echo "[4/4] Rejeu en deux fragments ($((L/2)) + $((L - L/2)) lignes), A puis B"
git show 377c59d:scripts/lib_demo_pipeline.sh > "$M/lib_A.sh"
rejouer() {   # $1 = A ou B, $2 = bibliothèque à sourcer
    local d="$M/rejeu_$1"; rm -rf "$d"; mkdir -p "$d/zeek"
    (
        export LOGS_ZEEK="$d/zeek" PY="$PY" POL="policy/mcp_autorises.yml" \
               ALERTES="$d/alertes.jsonl" GRAPHE="$d/graphe.jsonl" PEUPLER=0
        : > "$ALERTES"; : > "$GRAPHE"
        . "$2"
        head -n $((L/2)) "$M/zeek/http.log" > "$LOGS_ZEEK/http.log"; traiter_fragment
        cat "$M/zeek/http.log" > "$LOGS_ZEEK/http.log";              traiter_fragment
    )
    printf '%s : FREQUENCE_ANORMALE = %s ; lignes du journal = %s ; uniques = %s\n' "$1" \
        "$(grep -c '"FREQUENCE_ANORMALE"' "$d/alertes.jsonl")" "$(grep -c . "$d/alertes.jsonl")" \
        "$(sort -u "$d/alertes.jsonl" | grep -c .)"
}
rejouer A "$M/lib_A.sh" | tee "$M/resultat.txt"
rejouer B "scripts/lib_demo_pipeline.sh" | tee -a "$M/resultat.txt"
echo "[FIN] sorties dans $M"
