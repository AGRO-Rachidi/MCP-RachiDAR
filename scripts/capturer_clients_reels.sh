#!/usr/bin/env bash
# =============================================================================
# MCP-RachiDAR : capture de trafic produit par un VRAI client MCP (M7.1).
#
# POURQUOI. Le corpus v1.3 est forgé par nous (payloads JSON-RPC envoyés par
# curl vers de vrais serveurs). Un relecteur peut objecter : « vos sondes
# détectent VOTRE trafic, pas ce qu'une vraie bibliothèque cliente émet sur le
# fil ». Ce script lève l'objection : il pilote les mêmes cibles avec le SDK
# officiel (client.mjs, @modelcontextprotocol/sdk épinglé), capture la session
# RÉELLE (initialize + notifications/initialized + tools/list + tools/call),
# puis on passe les deux sondes dessus.
#
# PORTÉE HONNÊTE. Un vrai client émet une session LÉGITIME : il déclenche
# naturellement AUTH_ABSENTE, INVENTAIRE_OUTILS_EXPOSE et
# VERSION_PROTOCOLE_OBSOLETE sur une cible non authentifiée. Les flux
# d'ATTAQUE (Host usurpé pour le rebinding, désynchronisation en-tete/corps)
# restent forgés dans le corpus : par nature ce sont des requetes trafiquees,
# et le fetch de Node interdit de reecrire l'en-tete Host. Ce point est une
# limite assumee, ecrite dans docs/EVALUATION.md.
#
# Ne touche a aucun code de detection (gele, tag v0.9.1-gel-article).
#
# Usage :
#   bash scripts/capturer_clients_reels.sh <service-compose> <nom-cible> <port> <outil> <arg> [sortie.pcap]
# Exemple :
#   bash scripts/capturer_clients_reels.sh target-dnsrebind-vuln \
#        sentinel-target-dnsrebind-vuln 6300 echo message \
#        datasets/mcp-rachidar-corpus-v1/clients-reels/dnsrebind-vuln.pcap
# =============================================================================
set -uo pipefail
cd "$(dirname "$0")/.."

SERVICE="${1:?service docker-compose de la cible}"
CIBLE="${2:?nom du conteneur cible}"
PORT="${3:?port du serveur}"
OUTIL="${4:-echo}"
ARG="${5:-message}"
SORTIE="${6:-datasets/mcp-rachidar-corpus-v1/clients-reels/${SERVICE}.pcap}"

IMAGE_NODE="node:22.20.0-bookworm-slim"
IMAGE_CAPTURE="mcp-sentinel-capture:4.99.4"
RESEAU="mcp-sentinel-net"
CLIENT="sentinel-client-reel-ts"
CLIDIR="$(pwd)/scripts/client-reel-ts"
TMP="$(mktemp -d)"
trap 'docker stop -t 3 capture-reel "$CLIENT" >/dev/null 2>&1 || true; rm -rf "$TMP"' EXIT

# --- Garde-fou memoire (un plantage a deja eu lieu) ---
dispo_ko=$(awk '/MemAvailable/{print $2}' /proc/meminfo)
if [ "$dispo_ko" -lt 1048576 ]; then
    echo "[ARRET] memoire disponible < 1 Go ($((dispo_ko/1024)) Mo)" >&2
    exit 2
fi

# --- Dependances du client reel (installees une fois, hors versionnement) ---
if [ ! -d "$CLIDIR/node_modules/@modelcontextprotocol/sdk" ]; then
    echo "[0/4] Installation du SDK client (une fois)"
    docker run --rm -v "$CLIDIR":/app -w /app --network bridge \
        "$IMAGE_NODE" npm install --no-audit --no-fund >/dev/null 2>&1
fi
VSDK=$(grep '"version"' "$CLIDIR/node_modules/@modelcontextprotocol/sdk/package.json" | head -1 | sed -E 's/.*"version": *"([^"]+)".*/\1/')
echo "[i] SDK client officiel = $VSDK"

mkdir -p "$(dirname "$SORTIE")"

echo "[1/4] Demarrage de la cible : $SERVICE"
docker compose up -d "$SERVICE" >/dev/null 2>&1

echo "[2/4] Client reel attache au reseau $RESEAU"
docker run -d --rm --name "$CLIENT" --network "$RESEAU" \
    -v "$CLIDIR":/app -w /app --entrypoint sleep "$IMAGE_NODE" 300 >/dev/null

# Attendre que la cible accepte une connexion TCP (sondage via node : l'image
# node:slim n'a pas le /dev/tcp de bash). On tente une connexion au port ;
# succes -> la cible ecoute, on sort de la boucle.
for _ in $(seq 1 60); do
    if docker exec "$CLIENT" node -e "
        const net=require('net');
        const s=net.connect($PORT,'$CIBLE');
        s.on('connect',()=>{s.end();process.exit(0)});
        s.on('error',()=>process.exit(1));
        setTimeout(()=>process.exit(1),2000);" 2>/dev/null; then
        break
    fi
    sleep 2
done

echo "[3/4] Capture sur l'espace reseau de la cible (tcp port $PORT)"
docker run --rm --init --name capture-reel --network "container:$CIBLE" \
    "$IMAGE_CAPTURE" -i eth0 -U -s 0 -w - "tcp port $PORT" \
    > "$TMP/c.pcap" 2>"$TMP/c.err" &
for _ in $(seq 1 60); do grep -q "listening on" "$TMP/c.err" 2>/dev/null && break; sleep 0.5; done
sleep 1

echo "[4/4] Session MCP reelle : initialize + initialized + tools/list + tools/call"
docker exec "$CLIENT" node client.mjs \
    "http://$CIBLE:$PORT/mcp" "mcp-sentinel-client-reel-ts" "$OUTIL" "$ARG" || true

sleep 2
docker stop -t 3 capture-reel >/dev/null 2>&1 || true
cp "$TMP/c.pcap" "$SORTIE"
echo "[OK] capture ecrite : $SORTIE ($(stat -c%s "$SORTIE" 2>/dev/null) octets)"
