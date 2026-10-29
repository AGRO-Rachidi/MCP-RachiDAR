#!/usr/bin/env bash
# =============================================================================
# MCP-SENTINEL : capture de NÉGATIFS DIFFICILES (M5.2).
#
# But : éprouver les faux positifs de la sonde sur de vrais logiciels tiers qui
# parlent JSON, voire JSON-RPC 2.0, en clair sur HTTP, mais qui NE SONT PAS des
# serveurs MCP. Le cas le plus difficile est JSON-RPC 2.0 (même enveloppe que
# MCP) : si la sonde ne distinguait MCP que par « c'est du JSON-RPC », elle
# lèverait ici des alertes. La vérité terrain est donc : ZÉRO serveur MCP,
# ZÉRO alerte attendue.
#
# Un service à la fois (contrainte mémoire), cibles du labo arrêtées, garde-fou
# mémoire. Ne touche à aucun code de détection.
#
# Usage : bash scripts/capturer_negatif_json.sh <geth|couchdb|rqlite>
# =============================================================================
set -uo pipefail
cd "$(dirname "$0")/.."

SERVICE="${1:-}"
RESEAU="mcp-sentinel-net"
IMAGE_CLIENT="curlimages/curl:8.10.1"
IMAGE_CAPTURE="mcp-sentinel-capture:4.99.4"
SORTIE_DIR="datasets/mcp-sentinel-corpus-v1/negatifs-difficiles"
CLIENT="sentinel-client-negatif"
SRV="sentinel-negatif-$SERVICE"
TMP="$(mktemp -d)"
mkdir -p "$SORTIE_DIR"
trap 'docker stop -t 3 capture-neg "$CLIENT" "$SRV" >/dev/null 2>&1 || true; rm -rf "$TMP"' EXIT

dispo_ko=$(awk '/MemAvailable/{print $2}' /proc/meminfo)
[ "$dispo_ko" -lt 1048576 ] && { echo "[ARRÊT] mémoire < 1 Go" >&2; exit 2; }

case "$SERVICE" in
  geth)
    IMAGE="ethereum/client-go:v1.13.15"; PORT=8545
    docker run -d --rm --name "$SRV" --network "$RESEAU" "$IMAGE" \
      --dev --http --http.addr 0.0.0.0 --http.port 8545 \
      --http.api eth,net,web3 --nodiscover --maxpeers 0 >/dev/null
    ;;
  couchdb)
    IMAGE="couchdb:3.3.3"; PORT=5984
    docker run -d --rm --name "$SRV" --network "$RESEAU" \
      -e COUCHDB_USER=admin -e COUCHDB_PASSWORD=motdepasse "$IMAGE" >/dev/null
    ;;
  rqlite)
    IMAGE="rqlite/rqlite:8.26.7"; PORT=4001
    docker run -d --rm --name "$SRV" --network "$RESEAU" "$IMAGE" >/dev/null
    ;;
  *)
    echo "Service inconnu : '$SERVICE' (geth|couchdb|rqlite)" >&2; exit 1;;
esac

docker run -d --rm --name "$CLIENT" --network "$RESEAU" \
  --entrypoint sleep "$IMAGE_CLIENT" 300 >/dev/null
IP_CLIENT="$(docker inspect -f "{{(index .NetworkSettings.Networks \"$RESEAU\").IPAddress}}" "$CLIENT")"

# Disponibilité : on accepte tout code HTTP (même 401 pour CouchDB sans auth).
for _ in $(seq 1 90); do
  docker exec "$CLIENT" curl -s -o /dev/null -m 3 "http://$SRV:$PORT/" 2>/dev/null && break
  sleep 2
done

# Capture sur l'espace réseau du service.
docker run --rm --init --name capture-neg --network "container:$SRV" \
  "$IMAGE_CAPTURE" -i eth0 -U -s 0 -w - "tcp port $PORT" \
  > "$TMP/neg.pcap" 2>"$TMP/neg.err" &
for _ in $(seq 1 60); do grep -q "listening on" "$TMP/neg.err" 2>/dev/null && break; sleep 0.5; done
sleep 1

# q N : POST JSON-RPC 2.0 (geth) ; q JSON : requêtes JSON/HTTP (couchdb, rqlite).
rpc() { docker exec "$CLIENT" curl -s -o /dev/null -m 8 -X POST "http://$SRV:$PORT$1" \
          -H "Content-Type: application/json" -d "$2"; sleep 0.3; }
get() { docker exec "$CLIENT" curl -s -o /dev/null -m 8 "http://$SRV:$PORT$1"; sleep 0.3; }

case "$SERVICE" in
  geth)
    rpc / '{"jsonrpc":"2.0","id":1,"method":"web3_clientVersion","params":[]}'
    rpc / '{"jsonrpc":"2.0","id":2,"method":"eth_chainId","params":[]}'
    rpc / '{"jsonrpc":"2.0","id":3,"method":"eth_blockNumber","params":[]}'
    rpc / '{"jsonrpc":"2.0","id":4,"method":"net_version","params":[]}'
    rpc / '{"jsonrpc":"2.0","id":5,"method":"eth_gasPrice","params":[]}'
    rpc / '{"jsonrpc":"2.0","id":6,"method":"eth_accounts","params":[]}'
    rpc / '{"jsonrpc":"2.0","id":7,"method":"eth_getBlockByNumber","params":["latest",false]}'
    # Lot JSON-RPC 2.0 (batch), forme que MCP n'utilise pas mais JSON-RPC permet.
    rpc / '[{"jsonrpc":"2.0","id":8,"method":"eth_chainId","params":[]},{"jsonrpc":"2.0","id":9,"method":"eth_blockNumber","params":[]}]'
    ;;
  couchdb)
    A='-u admin:motdepasse'
    docker exec "$CLIENT" curl -s -o /dev/null -m 8 $A "http://$SRV:$PORT/"; sleep 0.3
    docker exec "$CLIENT" curl -s -o /dev/null -m 8 $A -X PUT "http://$SRV:$PORT/stock"; sleep 0.3
    docker exec "$CLIENT" curl -s -o /dev/null -m 8 $A -X POST "http://$SRV:$PORT/stock" \
      -H "Content-Type: application/json" -d '{"outil":"perceuse","quantite":3}'; sleep 0.3
    docker exec "$CLIENT" curl -s -o /dev/null -m 8 $A -X POST "http://$SRV:$PORT/stock/_find" \
      -H "Content-Type: application/json" -d '{"selector":{"quantite":{"$gt":1}}}'; sleep 0.3
    docker exec "$CLIENT" curl -s -o /dev/null -m 8 $A "http://$SRV:$PORT/_all_dbs"; sleep 0.3
    ;;
  rqlite)
    rpc '/db/execute?pretty' '["CREATE TABLE outils (id INTEGER PRIMARY KEY, nom TEXT)"]'
    rpc '/db/execute' '["INSERT INTO outils(nom) VALUES(\"perceuse\")"]'
    rpc '/db/query' '["SELECT * FROM outils"]'
    get '/status'
    get '/readyz'
    ;;
esac

sleep 2
docker stop -t 3 capture-neg >/dev/null 2>&1 || true
wait 2>/dev/null || true
docker stop -t 3 "$CLIENT" "$SRV" >/dev/null 2>&1 || true
cp "$TMP/neg.pcap" "$SORTIE_DIR/negatif-$SERVICE.pcap"
echo "Capture écrite : $SORTIE_DIR/negatif-$SERVICE.pcap (client $IP_CLIENT, service $SERVICE:$PORT)"
