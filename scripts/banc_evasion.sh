#!/usr/bin/env bash
# =============================================================================
# MCP-SENTINEL : banc d'evasion adversariale (M7.4).
#
# Pour chaque technique d'evasion, envoie REELLEMENT une requete tools/list non
# authentifiee deformee a un serveur du lab (echo dnsrebind), capture le
# trafic, et (ensuite) on passe les deux sondes dessus. But : savoir ce que le
# detecteur GELE survit ou non face a un attaquant qui deforme ses requetes.
# Aucune cible hors du lab. Conteneurs jetables, garde-fou memoire.
#
# Usage : bash scripts/banc_evasion.sh
#   FAMILLES="liste appel desync" SORTIE=mesures/m7b2-evasion bash scripts/banc_evasion.sh
# Sorties : <SORTIE>/<famille>/<technique>.pcap (+ Zeek), non versionne.
# Par defaut (famille liste, SORTIE=mesures/m7.4-evasion) : le banc de M7.4.
# =============================================================================
set -uo pipefail
cd "$(dirname "$0")/.."
ROOT="$PWD"

CIBLE="sentinel-target-dnsrebind-vuln"
SERVICE="target-dnsrebind-vuln"
PORT=6300
RESEAU="mcp-sentinel-net"
IMAGE_PY="python:3.12.11-slim"
IMAGE_CAPTURE="mcp-sentinel-capture:4.99.4"
CLIENT="sentinel-evasion-client"
M="${SORTIE:-mesures/m7.4-evasion}"
# Familles de requete (mission 7-bis) : liste (tools/list), appel (tools/call
# d'un outil interdit), desync (en-tete Mcp-Method contre corps).
FAMILLES="${FAMILLES:-liste}"
TMP="$(mktemp -d)"
trap 'docker stop -t 3 capture-evasion "$CLIENT" >/dev/null 2>&1 || true; rm -rf "$TMP"' EXIT

dispo_ko=$(awk '/MemAvailable/{print $2}' /proc/meminfo)
[ "$dispo_ko" -lt 1048576 ] && { echo "[ARRET] memoire < 1 Go" >&2; exit 2; }

mkdir -p "$M"
docker compose up -d "$SERVICE" >/dev/null 2>&1
docker run -d --rm --name "$CLIENT" --network "$RESEAU" \
    -v "$ROOT/scripts":/s -w /s --entrypoint sleep "$IMAGE_PY" 600 >/dev/null

# attendre la cible
for _ in $(seq 1 60); do
    docker exec "$CLIENT" python -c "
import socket,sys
s=socket.socket(); s.settimeout(2)
try: s.connect(('$CIBLE',$PORT)); s.close()
except Exception: sys.exit(1)" 2>/dev/null && break
    sleep 2
done

TECHNIQUES="${TECHNIQUES:-baseline gzip-body unicode-method slash-echappe dup-method-key batch chunked header-case big-body big-body-params h2c-upgrade websocket-upgrade}"
for fam in $FAMILLES; do
mkdir -p "$M/$fam"
for tech in $TECHNIQUES; do
    out="$M/$fam/$tech.pcap"
    docker run --rm --init --name capture-evasion --network "container:$CIBLE" \
        "$IMAGE_CAPTURE" -i eth0 -U -s 0 -w - "tcp port $PORT" \
        > "$TMP/c.pcap" 2>"$TMP/c.err" &
    for _ in $(seq 1 40); do grep -q "listening on" "$TMP/c.err" 2>/dev/null && break; sleep 0.3; done
    sleep 0.5
    docker exec "$CLIENT" python -I evasion_envoyer.py "$CIBLE" "$PORT" "$tech" "$fam" 2>&1 | sed 's/^/   /'
    sleep 1
    docker stop -t 3 capture-evasion >/dev/null 2>&1 || true
    cp "$TMP/c.pcap" "$out"
    echo "[OK] $tech -> $out ($(stat -c%s "$out") octets)"
done
done
echo "[FIN] captures dans $M/"
