#!/usr/bin/env bash
# =============================================================================
# MCP-SENTINEL : négatifs les PLUS confusables (M6.3) : A2A et LSP.
#
# A2A (Agent2Agent, SDK officiel a2a-sdk 1.3.0, Apache-2.0) et LSP (Language
# Server Protocol) parlent tous deux JSON-RPC 2.0, comme MCP. A2A a des
# méthodes PROPRES (message/send, tasks/get...) ; LSP partage la méthode
# `initialize` avec l'époque héritée de MCP : c'est le cas le plus piégeux.
# On rejoue des requêtes AUTHENTIQUES de chaque protocole vers un puits HTTP
# (scripts/sink_jsonrpc.py), on capture, et on mesurera les faux positifs MCP.
# Vérité terrain : ni A2A ni LSP ne sont du MCP, donc toute alerte est un faux
# positif.
#
# LSP sur HTTP n'est pas le transport standard de LSP (qui est stdio) : on
# teste ici le SCÉNARIO où du JSON-RPC LSP transiterait par HTTP, pour éprouver
# la confusabilité de la méthode `initialize`. C'est documenté comme tel.
#
# Un service à la fois. Usage : bash scripts/capturer_negatif_protocole.sh <a2a|lsp>
# =============================================================================
set -uo pipefail
cd "$(dirname "$0")/.."

PROTO="${1:-}"
RESEAU="mcp-sentinel-net"
IMAGE_CLIENT="curlimages/curl:8.10.1"
IMAGE_PY="python:3.12.11-slim"
IMAGE_CAPTURE="mcp-sentinel-capture:4.99.4"
SORTIE_DIR="datasets/mcp-sentinel-corpus-v1/negatifs-difficiles"
PORT=8900
SINK="sentinel-sink-$PROTO"
CLIENT="sentinel-client-$PROTO"
TMP="$(mktemp -d)"
mkdir -p "$SORTIE_DIR"
trap 'docker stop -t 3 capture-proto "$CLIENT" "$SINK" >/dev/null 2>&1 || true; rm -rf "$TMP"' EXIT

[ "$PROTO" = a2a ] || [ "$PROTO" = lsp ] || { echo "usage: $0 <a2a|lsp>" >&2; exit 1; }
dispo_ko=$(awk '/MemAvailable/{print $2}' /proc/meminfo); [ "$dispo_ko" -lt 1048576 ] && { echo "[ARRÊT] mémoire < 1 Go" >&2; exit 2; }

# Puits HTTP (scripts monté en lecture seule ; -I : Python isolé).
docker run -d --rm --name "$SINK" --network "$RESEAU" -v "$PWD/scripts:/s:ro" \
    "$IMAGE_PY" python3 -I /s/sink_jsonrpc.py "$PORT" >/dev/null
docker run -d --rm --name "$CLIENT" --network "$RESEAU" --entrypoint sleep "$IMAGE_CLIENT" 300 >/dev/null
IP_CLIENT="$(docker inspect -f "{{(index .NetworkSettings.Networks \"$RESEAU\").IPAddress}}" "$CLIENT")"
for _ in $(seq 1 60); do docker exec "$CLIENT" curl -s -o /dev/null -m 3 "http://$SINK:$PORT/" 2>/dev/null && break; sleep 1; done

docker run --rm --init --name capture-proto --network "container:$SINK" \
    "$IMAGE_CAPTURE" -i eth0 -U -s 0 -w - "tcp port $PORT" > "$TMP/p.pcap" 2>"$TMP/p.err" &
for _ in $(seq 1 60); do grep -q "listening on" "$TMP/p.err" 2>/dev/null && break; sleep 0.5; done
sleep 1

CT='Content-Type: application/json'
post() { docker exec "$CLIENT" curl -s -o /dev/null -m 8 -X POST "http://$SINK:$PORT$1" -H "$CT" -d "$2"; sleep 0.3; }
get()  { docker exec "$CLIENT" curl -s -o /dev/null -m 8 "http://$SINK:$PORT$1"; sleep 0.3; }

if [ "$PROTO" = a2a ]; then
    # Fiche d'agent (découverte A2A) puis requêtes JSON-RPC 2.0 A2A authentiques.
    get /.well-known/agent-card.json
    post / '{"jsonrpc":"2.0","id":1,"method":"message/send","params":{"message":{"role":"user","parts":[{"kind":"text","text":"bonjour"}],"messageId":"m1","kind":"message"},"metadata":{}}}'
    post / '{"jsonrpc":"2.0","id":2,"method":"message/stream","params":{"message":{"role":"user","parts":[{"kind":"text","text":"suite"}],"messageId":"m2","kind":"message"}}}'
    post / '{"jsonrpc":"2.0","id":3,"method":"tasks/get","params":{"id":"t-123","historyLength":10}}'
    post / '{"jsonrpc":"2.0","id":4,"method":"tasks/cancel","params":{"id":"t-123"}}'
else
    # Requêtes LSP authentiques (JSON-RPC 2.0). initialize est partagé avec MCP
    # hérité : c'est le piège. params LSP (processId, rootUri, capabilities).
    post / '{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"processId":4242,"rootUri":"file:///home/dev/projet","capabilities":{"textDocument":{"completion":{"completionItem":{"snippetSupport":true}}}},"clientInfo":{"name":"VSCode","version":"1.99"}}}'
    post / '{"jsonrpc":"2.0","method":"initialized","params":{}}'
    post / '{"jsonrpc":"2.0","method":"textDocument/didOpen","params":{"textDocument":{"uri":"file:///home/dev/projet/a.py","languageId":"python","version":1,"text":"print(1)"}}}'
    post / '{"jsonrpc":"2.0","id":2,"method":"textDocument/completion","params":{"textDocument":{"uri":"file:///home/dev/projet/a.py"},"position":{"line":0,"character":5}}}'
    post / '{"jsonrpc":"2.0","id":3,"method":"shutdown","params":null}'
fi

sleep 2
docker stop -t 3 capture-proto >/dev/null 2>&1 || true
wait 2>/dev/null || true
docker stop -t 3 "$CLIENT" "$SINK" >/dev/null 2>&1 || true
python3 scripts/fusionner_pcap.py "$SORTIE_DIR/negatif-$PROTO.pcap" "$TMP/p.pcap" 2>/dev/null || cp "$TMP/p.pcap" "$SORTIE_DIR/negatif-$PROTO.pcap"
echo "Capture écrite : $SORTIE_DIR/negatif-$PROTO.pcap (client $IP_CLIENT, proto $PROTO)"
