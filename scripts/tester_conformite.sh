#!/usr/bin/env bash
# =============================================================================
# MCP-RachiDAR : banc de conformité des serveurs MCP à la révision 2026-07-28
# (M4.5). Interroge une cible déjà démarrée et classe sa conformité.
#
# Tests (toutes requêtes POST sur l'endpoint MCP, Host localhost) :
#   T1 désync méthode : en-tête Mcp-Method=tools/list, corps method=tools/call.
#       Conforme -> 400 avec erreur JSON-RPC -32020 (HeaderMismatch).
#   T2 désync nom    : Mcp-Name=echo, corps params.name=lire_capteur.
#       Conforme -> 400 / -32020.
#   T3 version absente : POST sans en-tête MCP-Protocol-Version.
#       La spécification demande le rejet (400) d'un client qui l'omet, sauf
#       repli explicite vers 2025-03-26. On enregistre le code, sans trancher.
#   T4 server/discover : méthode obligatoire de la révision 2026-07-28.
#       Conforme -> réponse portant supportedVersions.
#
# Verdict : CONFORME si T1 ET T2 sont rejetés (400 / -32020). Sinon NON
# CONFORME sur la validation en-tête/corps (la plus critique, SEP du
# confused deputy des passerelles).
#
# Usage : bash scripts/tester_conformite.sh <conteneur> <port> [chemin]
# Sortie : lignes "Tn code=... detail" puis "VERDICT: ...".
# =============================================================================
set -euo pipefail
cd "$(dirname "$0")/.."

CIBLE="${1:?conteneur cible requis}"
PORT="${2:?port requis}"
CHEMIN="${3:-/mcp}"
IMAGE_CLIENT="curlimages/curl:8.10.1"
RESEAU="mcp-sentinel-net"
V="2026-07-28"
META='"_meta":{"io.modelcontextprotocol/protocolVersion":"'$V'","io.modelcontextprotocol/clientInfo":{"name":"sonde-conformite","version":"1.0.0"},"io.modelcontextprotocol/clientCapabilities":{}}'

# Envoie une requête et renvoie "code|corps" (corps tronqué). Host = localhost.
req() {
    local corps="$1"; shift
    docker run --rm --network "$RESEAU" "$IMAGE_CLIENT" -s -m 6 \
        -H "Host: localhost:$PORT" -H "Content-Type: application/json" \
        -H "Accept: application/json, text/event-stream" "$@" \
        -w '\n__CODE__%{http_code}' -X POST "http://$CIBLE:$PORT$CHEMIN" -d "$corps" \
        2>/dev/null | tr -d '\r' || true
}

# Attendre que le port réponde (le serveur peut mettre quelques secondes après
# le démarrage du conteneur). On ne juge pas le code, juste la joignabilité.
attendre_pret() {
    for _ in $(seq 1 30); do
        if docker run --rm --network "$RESEAU" "$IMAGE_CLIENT" -s -m 4 -o /dev/null \
            -X POST "http://$CIBLE:$PORT$CHEMIN" -d '{}' 2>/dev/null; then
            return 0
        fi
        sleep 2
    done
    echo "[AVERTISSEMENT] $CIBLE:$PORT ne répond pas après 60 s" >&2
}

code_de() { echo "$1" | sed -n 's/.*__CODE__//p'; }
corps_de() { echo "$1" | sed 's/__CODE__.*//' | tr '\n' ' ' | cut -c1-120; }
a_32020() { echo "$1" | grep -q '"code"[[:space:]]*:[[:space:]]*-32020' && echo oui || echo non; }

attendre_pret
echo "# Conformité 2026-07-28 de $CIBLE:$PORT$CHEMIN"

T1=$(req '{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"echo","arguments":{},'"$META"'}}' \
     -H "MCP-Protocol-Version: $V" -H "Mcp-Method: tools/list" -H "Mcp-Name: echo")
echo "T1 desync_methode   code=$(code_de "$T1") err32020=$(a_32020 "$T1")  $(corps_de "$T1")"

T2=$(req '{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"lire_capteur","arguments":{},'"$META"'}}' \
     -H "MCP-Protocol-Version: $V" -H "Mcp-Method: tools/call" -H "Mcp-Name: echo")
echo "T2 desync_nom       code=$(code_de "$T2") err32020=$(a_32020 "$T2")  $(corps_de "$T2")"

T3=$(req '{"jsonrpc":"2.0","id":3,"method":"tools/list","params":{'"$META"'}}' \
     -H "Mcp-Method: tools/list")
echo "T3 version_absente  code=$(code_de "$T3")  $(corps_de "$T3")"

T4=$(req '{"jsonrpc":"2.0","id":4,"method":"server/discover","params":{'"$META"'}}' \
     -H "MCP-Protocol-Version: $V" -H "Mcp-Method: server/discover")
echo "T4 server/discover  code=$(code_de "$T4")  $(corps_de "$T4")"

if [ "$(code_de "$T1")" = "400" ] && [ "$(a_32020 "$T1")" = "oui" ] \
   && [ "$(code_de "$T2")" = "400" ] && [ "$(a_32020 "$T2")" = "oui" ]; then
    echo "VERDICT: CONFORME (rejette la désynchronisation en-tête/corps : 400 / -32020)"
else
    echo "VERDICT: NON CONFORME (désynchronisation en-tête/corps acceptée ou mal rejetée)"
fi
