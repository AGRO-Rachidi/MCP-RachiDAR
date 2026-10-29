#!/usr/bin/env bash
# =============================================================================
# MCP-SENTINEL : capture du JEU DE TEST AVEUGLE (M5.1).
#
# Les scénarios viennent d'un sous-agent qui n'a pas vu l'implémentation
# (datasets/.../test-aveugle/scenarios.csv). On les REJOUE en trafic réel sans
# modifier ses attentes. La détection est GELÉE (tag git gel-detection-m5).
#
# Chaque scénario est traduit ici en une requête HTTP concrète. Les cibles
# sont démarrées deux au plus à la fois (contrainte mémoire ; garde-fou : on
# s'arrête si la mémoire disponible tombe sous 1 Go). On ATTEND que chaque
# cible réponde (dispo TCP) AVANT de lancer la capture, pour ne pas manquer de
# requêtes ni polluer le pcap avec les essais de disponibilité. Étiquetage par
# port source TCP, comme le reste de l'outillage.
#
# Prérequis : images des cibles construites ; scripts/capture construit ;
# AUCUN gros téléchargement concurrent (il surcharge la machine).
# Usage : bash scripts/generer_test_aveugle.sh
# =============================================================================
set -uo pipefail
cd "$(dirname "$0")/.."

SORTIE_DIR="datasets/mcp-sentinel-corpus-v1/test-aveugle"
ETIQUETTES="$SORTIE_DIR/test-aveugle.labels.csv"
IMAGE_CLIENT="curlimages/curl:8.10.1"
IMAGE_CAPTURE="mcp-sentinel-capture:4.99.4"
RESEAU="mcp-sentinel-net"
CLIENT="sentinel-client-aveugle"
TMP=""

echo "scenario,cible,port_serveur,ip_client,port_client,code_http,alerte_attendue" > "$ETIQUETTES"

verifier_memoire() {
    local dispo_ko
    dispo_ko=$(awk '/MemAvailable/{print $2}' /proc/meminfo)
    if [ "$dispo_ko" -lt 1048576 ]; then
        echo "[ARRÊT] mémoire disponible < 1 Go ($((dispo_ko/1024)) Mo), garde-fou." >&2
        exit 2
    fi
}

demarrer_groupe() {
    verifier_memoire
    TMP="$(mktemp -d)"
    GROUPE_SPECS=("$@")
    local services=()
    for spec in "$@"; do services+=("${spec%%:*}"); done
    docker compose up -d "${services[@]}" >/dev/null 2>&1
    docker run -d --rm --name "$CLIENT" --network "$RESEAU" \
        --entrypoint sleep "$IMAGE_CLIENT" 900 >/dev/null
    IP_CLIENT="$(docker inspect -f "{{(index .NetworkSettings.Networks \"$RESEAU\").IPAddress}}" "$CLIENT")"
    # Attendre que chaque cible réponde (connexion TCP acceptée, quel que soit
    # le code HTTP), AVANT la capture. uvicorn (pinot, mcp-2026) peut mettre
    # plusieurs dizaines de secondes.
    for spec in "${GROUPE_SPECS[@]}"; do
        local conteneur="${spec#*:}"; conteneur="${conteneur%%:*}"
        local port="${spec##*:}" ok=""
        for _ in $(seq 1 90); do
            if docker exec "$CLIENT" curl -s -o /dev/null -m 3 "http://$conteneur:$port/" 2>/dev/null; then
                ok=1; break
            fi
            sleep 2
        done
        [ -n "$ok" ] || echo "[AVERTISSEMENT] $conteneur:$port ne répond pas" >&2
    done
    # Lancer une capture tcpdump par cible (après la disponibilité).
    local i=0
    for spec in "${GROUPE_SPECS[@]}"; do
        local conteneur="${spec#*:}"; conteneur="${conteneur%%:*}"
        local port="${spec##*:}"
        docker run --rm --init --name "capture-$i" --network "container:$conteneur" \
            "$IMAGE_CAPTURE" -i eth0 -U -s 0 -w - "tcp port $port" \
            > "$TMP/g$i.pcap" 2>"$TMP/g$i.err" &
        i=$((i+1))
    done
    for j in $(seq 0 $((i-1))); do
        for _ in $(seq 1 60); do
            grep -q "listening on" "$TMP/g$j.err" 2>/dev/null && break
            sleep 0.5
        done
    done
    sleep 1
}

# $1 id  $2 conteneur  $3 port  $4 methode  $5 chemin  $6 attente  [options curl]
aveugle_requete() {
    local id="$1" conteneur="$2" port="$3" meth="$4" chemin="$5" attente="$6"; shift 6
    local res rc
    res="$(docker exec "$CLIENT" curl -s -o /dev/null -m 8 \
        -w '%{local_port},%{http_code}' -X "$meth" "http://$conteneur:$port$chemin" "$@" 2>/dev/null)"
    rc=$?
    if [ $rc -ne 0 ] || [ -z "$res" ]; then res="0,000"; fi
    echo "$id,$conteneur,$port,$IP_CLIENT,$res,$attente" >> "$ETIQUETTES"
    sleep 0.3
}

terminer_groupe() {
    local nom="$1" i=0
    sleep 2
    for _ in "${GROUPE_SPECS[@]}"; do docker stop -t 3 "capture-$i" >/dev/null 2>&1 || true; i=$((i+1)); done
    wait 2>/dev/null || true
    docker stop -t 3 "$CLIENT" >/dev/null 2>&1 || true
    python3 scripts/fusionner_pcap.py "$SORTIE_DIR/test-aveugle-$nom.pcap" "$TMP"/g*.pcap
    rm -rf "$TMP"; TMP=""
    local services=()
    for spec in "${GROUPE_SPECS[@]}"; do services+=("${spec%%:*}"); done
    docker compose stop "${services[@]}" >/dev/null 2>&1 || true
}

LISTE='{"jsonrpc":"2.0","id":2,"method":"tools/list","params":{}}'
ECHO='{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"echo","arguments":{"message":"x"}}}'
READQ='{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"read_query","arguments":{"query":"SELECT 1"}}}'
CT='Content-Type: application/json'
ACC='Accept: application/json, text/event-stream'
trap 'docker stop -t 3 "$CLIENT" capture-0 capture-1 >/dev/null 2>&1 || true; rm -rf "${TMP:-}"' EXIT

echo "[Groupe A] pinot-vuln + fake-pinot (S01, S03, S06)"
demarrer_groupe "fake-pinot:sentinel-fake-pinot:9000" "target-pinot-vuln:sentinel-target-pinot-vuln:8080"
aveugle_requete S06 sentinel-target-pinot-vuln 8080 POST /mcp INVENTAIRE_OUTILS_EXPOSE -H "$CT" -H "$ACC" -H "Host: localhost:8080" -H "MCP-Protocol-Version: 2025-06-18" -d "$LISTE"
aveugle_requete S01 sentinel-target-pinot-vuln 8080 POST /mcp aucune -H "$CT" -H "$ACC" -H "Host: localhost:8080" -H "MCP-Protocol-Version: 2025-06-18" -d "$READQ"
aveugle_requete S03 sentinel-fake-pinot 9000 GET /health aucune -H "Host: localhost:9000"
terminer_groupe A

echo "[Groupe B] mcp-2026 + mcp-2026-nonconforme (S04, S05, S08, S09)"
demarrer_groupe "target-mcp-2026:sentinel-target-mcp-2026:6400" "target-mcp-2026-nonconforme:sentinel-target-mcp-2026-nonconforme:6401"
META='"_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28","io.modelcontextprotocol/clientInfo":{"name":"test-aveugle","version":"1.0"},"io.modelcontextprotocol/clientCapabilities":{}}'
ECHO26='{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"echo","arguments":{"message":"x"},'"$META"'}}'
aveugle_requete S04 sentinel-target-mcp-2026 6400 GET / aucune -H "Host: localhost:6400"
aveugle_requete S05 sentinel-target-mcp-2026 6400 POST /mcp AUTH_ABSENTE -H "$CT" -H "$ACC" -H "Host: localhost:6400" -H "MCP-Protocol-Version: 2026-07-28" -H "Mcp-Method: tools/call" -H "Mcp-Name: echo" -d "$ECHO26"
# S09 : le scénario demande un client qui ANNONCE la version héritée 2025-03-26.
# On l'envoie donc en style hérité (corps JSON-RPC simple, sans _meta ni
# en-têtes Mcp-*), pour que la version annoncée soit cohérente entre en-tête et
# corps. Une version mise dans un _meta 2026 masquerait l'en-tête (la sonde,
# par conception, fait foi du corps en révision 2026-07-28).
aveugle_requete S09 sentinel-target-mcp-2026 6400 POST /mcp VERSION_PROTOCOLE_OBSOLETE -H "$CT" -H "$ACC" -H "Host: localhost:6400" -H "MCP-Protocol-Version: 2025-03-26" -d "$ECHO"
aveugle_requete S08 sentinel-target-mcp-2026-nonconforme 6401 POST /mcp DESYNC_EN_TETE_CORPS -H "$CT" -H "$ACC" -H "Host: localhost:6401" -H "MCP-Protocol-Version: 2026-07-28" -H "Mcp-Method: tools/list" -H "Mcp-Name: echo" -d "$ECHO26"
terminer_groupe B

echo "[Groupe C] dnsrebind-vuln + dnsrebind-patched (S07, S10)"
demarrer_groupe "target-dnsrebind-vuln:sentinel-target-dnsrebind-vuln:6300" "target-dnsrebind-patched:sentinel-target-dnsrebind-patched:6301"
aveugle_requete S07 sentinel-target-dnsrebind-vuln 6300 POST /mcp REBINDING_DNS -H "$CT" -H "$ACC" -H "Host: evil.attacker.example:6300" -H "Origin: https://evil.attacker.example" -H "Authorization: Bearer jeton-factice-du-labo" -H "MCP-Protocol-Version: 2025-06-18" -d "$ECHO"
aveugle_requete S10 sentinel-target-dnsrebind-patched 6301 POST /mcp SERVEUR_NON_DECLARE -H "$CT" -H "$ACC" -H "Host: localhost:6301" -H "Authorization: Bearer jeton-factice-du-labo" -H "MCP-Protocol-Version: 2025-06-18" -d "$ECHO"
terminer_groupe C

echo "[Groupe D] inspector-patched (S02)"
demarrer_groupe "target-inspector-patched:sentinel-target-inspector-patched:6277"
JETON="$(docker logs sentinel-target-inspector-patched 2>&1 | grep -oE 'MCP_PROXY_AUTH_TOKEN=[0-9a-f]+' | head -1 | cut -d= -f2)"
echo "      jeton Inspector patched : ${JETON:0:8}... (lu dans les logs)"
aveugle_requete S02 sentinel-target-inspector-patched 6277 POST /message aucune -H "$CT" -H "$ACC" -H "Host: localhost:6277" -H "Authorization: Bearer ${JETON:-invalide}" -d "$LISTE"
terminer_groupe D

echo "Terminé. Étiquettes : $ETIQUETTES"
cut -d, -f1,2,6,7 "$ETIQUETTES"
