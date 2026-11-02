#!/usr/bin/env bash
# =============================================================================
# MCP-SENTINEL : démonstration EN CONTINU, en direct (M6.5).
#
# But : prouver que la chaîne fonctionne EN DIRECT (pas sur un PCAP figé) et
# SANS intervention. Zeek écoute l'interface du réseau mcp-sentinel-net ; un
# générateur alterne trafic normal, attaques et serveurs ÉPHÉMÈRES (qui
# apparaissent puis disparaissent) ; une boucle lit les journaux Zeek, en tire
# les alertes, peuple Neo4j ; le dashboard reflète tout cela. On mesure le
# délai entre une requête et l'apparition de son alerte, et on photographie le
# dashboard (HTML + API) dans docs/demo/.
#
# Garde-fous : deux cibles du labo au plus à la fois ; arrêt si la mémoire
# disponible passe sous 1 Go. Tout reste local.
#
# Usage : bash scripts/demo_continue.sh [duree_secondes]   (défaut 1800 = 30 min)
# =============================================================================
set -uo pipefail
cd "$(dirname "$0")/.."

DUREE="${1:-1800}"
PY="$HOME/anaconda3/bin/python"
POL="policy/mcp_autorises.yml"
RESEAU="mcp-sentinel-net"
IMG_CLIENT="curlimages/curl:8.10.1"
DEMO="docs/demo"; mkdir -p "$DEMO" logs
LOGS_ZEEK="$(mktemp -d)"
ALERTES="logs/demo-alertes.jsonl"; GRAPHE="logs/demo-graphe.jsonl"
: > "$ALERTES"; : > "$GRAPHE"; : > "$DEMO/latences.csv"
echo "scenario,t_envoi,t_detection,latence_s" > "$DEMO/latences.csv"
[ -f .env ] && { set -a; . ./.env; set +a; }
BR="br-$(docker network inspect "$RESEAU" -f '{{.Id}}' 2>/dev/null | cut -c1-12)"

PIDS=()
terminer() {
    echo "[demo] arrêt et nettoyage..."
    for p in "${PIDS[@]:-}"; do kill "$p" 2>/dev/null || true; done
    [ -n "${DASH:-}" ] && kill "$DASH" 2>/dev/null || true
    docker stop -t 3 demo-zeek >/dev/null 2>&1 || true
    docker compose stop target-mcp-2026 target-dnsrebind-vuln target-mcp-2026-nonconforme target-pinot-vuln fake-pinot >/dev/null 2>&1 || true
    rm -rf "$LOGS_ZEEK"
    echo "[demo] Neo4j laissé tourné pour consultation du dashboard ; l'arrêter avec : docker compose stop neo4j"
}
trap terminer EXIT
mem_ok() { [ "$(awk '/MemAvailable/{print $2}' /proc/meminfo)" -ge 1048576 ]; }

echo "[demo] 1. Neo4j"
docker compose up -d neo4j >/dev/null 2>&1
for _ in $(seq 1 60); do
    docker exec sentinel-neo4j cypher-shell -u neo4j -p "${NEO4J_PASSWORD:-change-me-in-env-file}" "RETURN 1" >/dev/null 2>&1 && break
    sleep 2
done

echo "[demo] 2. Zeek EN DIRECT sur $BR"
docker run -d --rm --name demo-zeek --net=host --cap-add=NET_RAW --cap-add=NET_ADMIN \
    -v "$PWD:/data:ro" -v "$LOGS_ZEEK:/out" -w /out zeek/zeek:9.0.0 \
    zeek -C -i "$BR" /data/zeek-mcp-sentinel/scripts LogAscii::use_json=T >/dev/null 2>&1

echo "[demo] 3. Dashboard (Flask) en fond"
NEO4J_PASSWORD="${NEO4J_PASSWORD:-change-me-in-env-file}" \
    LOG_ALERTES_PATH="$ALERTES" "$PY" dashboard/app.py >logs/demo-dashboard.log 2>&1 &
DASH=$!
for _ in $(seq 1 30); do curl -s -o /dev/null -m 2 http://localhost:5000/ 2>/dev/null && break; sleep 1; done

FIN=$(( $(date +%s) + DUREE ))

# --- Boucle pipeline INCRÉMENTALE : on ne lit que les NOUVELLES lignes du
# http.log depuis la dernière fois (position mémorisée en nombre de lignes),
# au lieu de ré-analyser tout le journal cumulatif à chaque cycle (M6.7.1).
# Coût par cycle constant -> latence basse et stable. Rotation gérée : si le
# journal a rétréci (rotation/troncature), on repart du début du nouveau
# fichier. Les alertes de chaque fragment s'ajoutent au journal cumulatif (pour
# la trace et la sonde de latence) et peuplent Neo4j (MERGE idempotent).
(
  lu=0
  while [ "$(date +%s)" -lt "$FIN" ]; do
    if [ -f "$LOGS_ZEEK/http.log" ]; then
      tot=$(wc -l < "$LOGS_ZEEK/http.log" 2>/dev/null || echo 0)
      [ "$tot" -lt "$lu" ] && lu=0   # rotation ou troncature
      if [ "$tot" -gt "$lu" ]; then
        tail -n +"$((lu+1))" "$LOGS_ZEEK/http.log" | head -n "$((tot-lu))" \
            > "$LOGS_ZEEK/frag.log" 2>/dev/null || true
        lu=$tot
        "$PY" analyzer/zeek_parser.py "$LOGS_ZEEK/frag.log" -p "$POL" \
            -l "$LOGS_ZEEK/frag-alertes.jsonl" -g "$LOGS_ZEEK/frag-graphe.jsonl" >/dev/null 2>&1 || true
        cat "$LOGS_ZEEK/frag-alertes.jsonl" >> "$ALERTES" 2>/dev/null || true
        cat "$LOGS_ZEEK/frag-graphe.jsonl"  >> "$GRAPHE"  2>/dev/null || true
        "$PY" analyzer/neo4j_peupler.py "$LOGS_ZEEK/frag-alertes.jsonl" \
            "$LOGS_ZEEK/frag-graphe.jsonl" >/dev/null 2>&1 || true
      fi
    fi
    sleep 5
  done
) & PIDS+=($!)

# --- Instantanés du dashboard (HTML + API) toutes les 60 s ---
(
  i=0
  while [ "$(date +%s)" -lt "$FIN" ]; do
    curl -s -m 5 http://localhost:5000/            > "$DEMO/dashboard-$(printf '%02d' $i).html" 2>/dev/null || true
    curl -s -m 5 http://localhost:5000/api/health  > "$DEMO/health-$(printf '%02d' $i).json" 2>/dev/null || true
    i=$((i+1)); sleep 300
  done
) & PIDS+=($!)

# --- Sonde de LATENCE : attaque rebinding marquée, délai jusqu'à l'alerte ---
sonde_latence() {
    local hote="evil-$(date +%s).attacker.example"
    local t0; t0=$(date +%s.%N)
    docker run --rm --network "$RESEAU" "$IMG_CLIENT" -s -o /dev/null -m 6 \
        -X POST "http://sentinel-target-dnsrebind-vuln:6300/mcp" \
        -H "Content-Type: application/json" -H "Accept: application/json, text/event-stream" \
        -H "Host: $hote:6300" -H "Origin: https://$hote" \
        -H "Authorization: Bearer jeton-labo" -H "MCP-Protocol-Version: 2025-06-18" \
        -d '{"jsonrpc":"2.0","id":9,"method":"tools/call","params":{"name":"echo","arguments":{"message":"x"}}}' 2>/dev/null || true
    # On attend l'alerte portant CET hôte usurpé précis (unique par sonde),
    # pour mesurer la latence de CETTE requête (pas d'une attaque antérieure).
    # Fenêtre large : la latence inclut le tampon de journalisation de Zeek en
    # direct plus la période de la boucle pipeline ; c'est la latence RÉELLE de
    # bout en bout de cette architecture, on la mesure telle quelle.
    for _ in $(seq 1 240); do
        if grep -q "$hote" "$ALERTES" 2>/dev/null; then
            local t1; t1=$(date +%s.%N)
            awk -v s="rebinding" -v a="$t0" -v b="$t1" 'BEGIN{printf "%s,%.2f,%.2f,%.2f\n",s,a,b,b-a}' >> "$DEMO/latences.csv"
            return
        fi
        sleep 0.5
    done
}

# --- Générateur de trafic : normal + attaques + serveur éphémère ---
echo "[demo] 4. Générateur de trafic (durée ${DUREE}s)"
docker compose up -d target-dnsrebind-vuln >/dev/null 2>&1   # cible stable
META='"_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28","io.modelcontextprotocol/clientInfo":{"name":"demo","version":"1"},"io.modelcontextprotocol/clientCapabilities":{}}'
cli() { docker run --rm --network "$RESEAU" "$IMG_CLIENT" -s -o /dev/null -m 6 "$@" 2>/dev/null || true; }
cycle=0
while [ "$(date +%s)" -lt "$FIN" ]; do
    mem_ok || { echo "[demo][ARRÊT] mémoire < 1 Go"; break; }
    cycle=$((cycle+1))
    # Normal : echo authentifié sur dnsrebind-vuln (Host cohérent).
    cli -X POST "http://sentinel-target-dnsrebind-vuln:6300/mcp" -H "Content-Type: application/json" \
        -H "Accept: application/json, text/event-stream" -H "Host: localhost:6300" \
        -H "Authorization: Bearer ok" -H "MCP-Protocol-Version: 2025-06-18" \
        -d '{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"echo","arguments":{"message":"salut"}}}'
    # Attaque rebinding (Host usurpé) + mesure de latence, EN FOND pour ne pas
    # bloquer le générateur. Lancée périodiquement (quelques échantillons).
    if [ $(( cycle % 4 )) -eq 1 ]; then sonde_latence & PIDS+=($!); fi
    # Serveur ÉPHÉMÈRE : un cycle sur trois, on fait apparaître mcp-2026
    # nonconforme (désync), on l'exerce, puis on le fait disparaître.
    if [ $((cycle % 3)) -eq 0 ]; then
        docker compose up -d target-mcp-2026-nonconforme >/dev/null 2>&1
        for _ in $(seq 1 20); do cli -o /dev/null "http://sentinel-target-mcp-2026-nonconforme:6401/" && break; sleep 1; done
        cli -X POST "http://sentinel-target-mcp-2026-nonconforme:6401/mcp" -H "Content-Type: application/json" \
            -H "Accept: application/json, text/event-stream" -H "Host: localhost:6401" \
            -H "MCP-Protocol-Version: 2026-07-28" -H "Mcp-Method: tools/list" -H "Mcp-Name: echo" \
            -d '{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"echo","arguments":{"message":"x"},'"$META"'}}'
        sleep 5
        docker compose stop target-mcp-2026-nonconforme >/dev/null 2>&1   # il DISPARAÎT
    fi
    sleep 10
done

echo "[demo] fin de la fenêtre ; dernier passage pipeline + instantané"
cp "$LOGS_ZEEK/http.log" "$LOGS_ZEEK/http.snap" 2>/dev/null || true
"$PY" analyzer/zeek_parser.py "$LOGS_ZEEK/http.snap" -p "$POL" -l "$ALERTES" -g "$GRAPHE" >/dev/null 2>&1 || true
"$PY" analyzer/neo4j_peupler.py "$ALERTES" "$GRAPHE" >/dev/null 2>&1 || true
curl -s -m 5 http://localhost:5000/ > "$DEMO/dashboard-final.html" 2>/dev/null || true
echo "[demo] alertes totales : $(grep -c . "$ALERTES" 2>/dev/null || echo 0)"
echo "[demo] latences : $DEMO/latences.csv"
cat "$DEMO/latences.csv"
