#!/usr/bin/env bash
# =============================================================================
# MCP-RachiDAR, 9B.4 : ordre des barrières (Host, lecture du corps, jeton) des
# SDK officiels, et ce que NOS constats en concluent.
#
# Règle mise à l'épreuve (M9.7) : « un 400/422 en réponse à une requête sans
# jeton est un refus du CONTENU, donc APRÈS les barrières d'authentification et
# de Host » (vérifiée jusqu'ici pour le SDK Python seulement).
#
# Serveurs (un à la fois, réseau du labo) :
#   ts-v1 : SDK TypeScript officiel v1 1.32.2 (targets/ts-ordre-barrieres)
#   ts-v2 : SDK TypeScript officiel v2 (server 2.4.0, express 2.0.2)
#   py    : SDK Python officiel 2.3.0 (cible mcp-2026-protege, mode labo, en clair)
#   ts-v1-ouvert, ts-v2-ouvert : mêmes SDK SANS jeton exigé (Host toujours contrôlé)
# Cas (C = sans jeton ; T = témoins avec jeton, serveurs TypeScript seulement) :
#   C1 initialize valide, Host légitime      C2 initialize valide, Host d'attaquant
#   C3 JSON mal formé                         C4 JSON valide, pas du JSON-RPC
#   C5 initialize, en-tête de version invalide
#   T1 initialize valide avec jeton           T2 JSON mal formé avec jeton
# Trafic GÉNÉRÉ PAR NOUS, capturé, puis analysé par la sonde PCAP et constats.py.
# Usage : bash scripts/banc_ordre_barrieres.sh   (sortie : mesures/9b4/ordre_barrieres/)
# =============================================================================
set -u
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT"
M="$ROOT/mesures/9b4/ordre_barrieres"
RESEAU="mcp-sentinel-net"
IMG_NODE="node:22.20.0-bookworm-slim"
IMG_CURL="curlimages/curl:8.10.1"
IMG_CAPTURE="mcp-sentinel-capture:4.99.4"
IMG_PY_SRV="mcp-sentinel-lab-target-mcp-2026-protege"
SRV="sentinel-ts-barrieres"          # même nom réseau pour les trois serveurs
CLIENT="sentinel-client-barrieres"
PY="$HOME/anaconda3/bin/python"
JETON=$("$PY" -c 'import secrets;print(secrets.token_urlsafe(24))')   # labo, jamais écrit

nettoyer() {
    docker stop -t 2 capture-barrieres "$CLIENT" "$SRV" >/dev/null 2>&1
    docker run --rm -v "$M":/d alpine:3.20.3 chown -R "$(id -u):$(id -g)" /d >/dev/null 2>&1
}
trap nettoyer EXIT
ko=$(awk '/MemAvailable/{print $2}' /proc/meminfo)
echo "    mémoire disponible : $((ko / 1024)) Mo"
[ "$ko" -lt 1048576 ] && { echo "[ARRET] memoire < 1 Go" >&2; exit 2; }
rm -rf "$M" && mkdir -p "$M/pcap" && chmod 777 "$M/pcap"
: > "$M/essais.jsonl"

INIT='{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-11-25","capabilities":{},"clientInfo":{"name":"banc-barrieres","version":"0"}}}'

essai() {   # $1 serveur, $2 cas, $3 Host, $4 corps, puis en-têtes supplémentaires
    local s="$1" cas="$2" hote="$3" corps="$4"; shift 4
    local code
    code=$(docker exec "$CLIENT" curl -s -o /dev/null -w '%{http_code}' -m 10 -X POST \
        "http://$SRV:$PORT/mcp" -H "Host: $hote" -H "Content-Type: application/json" \
        -H "Accept: application/json, text/event-stream" "$@" --data-raw "$corps")
    printf '{"heure":"%s","serveur":"%s","cas":"%s","code":%s}\n' "$(date -u +%H:%M:%S)" "$s" "$cas" "${code:-0}" | tee -a "$M/essais.jsonl"
}

lancer_serveur() {   # $1 = ts-v1 | ts-v2 | py
    case "$1" in
      ts-v1|ts-v2|ts-v1-ouvert|ts-v2-ouvert)
        GEN="${1#ts-}"; GEN="${GEN%-ouvert}"; AUTH=1
        case "$1" in *-ouvert) AUTH=0 ;; esac
        PORT=6411; [ "$GEN" = v2 ] && PORT=6412
        LEGIT="$SRV:$PORT"                     # nom déclaré dans allowedHosts
        docker run -d --rm --name "$SRV" --network "$RESEAU" --ip 172.20.10.46 --memory 256m \
            -v "$ROOT/targets/ts-ordre-barrieres":/app:ro -w /app \
            -e GENERATION="$GEN" -e AUTH="$AUTH" -e PORT="$PORT" -e NOM="$SRV" -e JETON_LABO="$JETON" \
            "$IMG_NODE" node server.mjs >/dev/null ;;
      py)
        PORT=6402
        # Nom FIXÉ dans le code de la cible Python (seul Host autorisé) : alias réseau.
        LEGIT="sentinel-target-mcp-2026-protege:$PORT"
        docker run -d --rm --name "$SRV" --network "$RESEAU" --ip 172.20.10.46 --memory 256m \
            --network-alias sentinel-target-mcp-2026-protege -e LABO_CLE_JWT="$JETON" -e LABO_EMETTEUR="http://sentinel-as-labo:9000" \
            -e LABO_TLS=0 "$IMG_PY_SRV" >/dev/null ;;
    esac
    for _ in $(seq 1 30); do
        docker exec "$CLIENT" curl -s -o /dev/null -m 2 "http://$SRV:$PORT/" && return 0
        sleep 1
    done
    echo "[ERREUR] $1 ne répond pas" >&2; docker logs "$SRV" 2>&1 | tail -5 >&2; return 1
}

echo "[1/3] Poste client et capture"
docker run -d --rm --name "$CLIENT" --network "$RESEAU" --ip 172.20.30.243 \
    --entrypoint sleep "$IMG_CURL" 600 >/dev/null
docker run -d --rm --init --name capture-barrieres --network "container:$CLIENT" \
    -v "$M/pcap":/p --entrypoint tcpdump "$IMG_CAPTURE" -i eth0 -U -s 0 \
    -w /p/barrieres.pcap 'tcp port 6411 or tcp port 6412 or tcp port 6402' >/dev/null
sleep 2

echo "[2/3] Essais, un serveur à la fois"
for s in ts-v1 ts-v2 py ts-v1-ouvert ts-v2-ouvert; do
    lancer_serveur "$s" || continue
    essai "$s" C1 "$LEGIT" "$INIT"
    essai "$s" C2 "evil.attacker.example:$PORT" "$INIT"
    essai "$s" C3 "$LEGIT" '{"jsonrpc":"2.0","id":3,"method":"initialize",'
    essai "$s" C4 "$LEGIT" '{"bonjour":"pas du JSON-RPC"}'
    essai "$s" C5 "$LEGIT" "$INIT" -H "MCP-Protocol-Version: 1999-01-01"
    if [ "$s" = ts-v1 ] || [ "$s" = ts-v2 ]; then
        essai "$s" T1 "$LEGIT" "$INIT" -H "Authorization: Bearer $JETON"
        essai "$s" T2 "$LEGIT" '{"jsonrpc":"2.0","id":3,"method":"initialize",' \
            -H "Authorization: Bearer $JETON"
    fi
    docker logs "$SRV" > "$M/journal_$s.txt" 2>&1
    docker stop -t 2 "$SRV" >/dev/null 2>&1
    sleep 2
done
sleep 2
nettoyer
trap - EXIT

echo "[3/3] Ce qu'en concluent NOS sondes (sonde PCAP + constats, politique qui déclare les noms)"
"$PY" - "$M" <<'EOF'
import io, json, sys, contextlib
sys.path.insert(0, "analyzer")
import mcp_fingerprint as m, constats as k
from politique import Politique
d = sys.argv[1]
# Politique minimale : les noms légitimes du banc sont déclarés, pour ne mesurer
# QUE la lecture des codes de refus (sans le faux positif L08 des noms courts).
pol = Politique({"serveurs": [
    {"nom": "ts", "port": p, "noms_dns": ["sentinel-ts-barrieres"]} for p in (6411, 6412)] + [
    {"nom": "py", "port": 6402, "noms_dns": ["sentinel-target-mcp-2026-protege"]}]})
with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
    ev = m.analyser_pcap(f"{d}/pcap/barrieres.pcap", politique=pol)["alertes"]
# Les serveurs passent l'un après l'autre sur la même adresse : l'heure de chaque
# événement le rattache à son serveur (heures des essais dans essais.jsonl).
for e in sorted(ev, key=lambda x: str(x.get("timestamp"))):
    c = k.classer(e)
    print(f"{str(e.get('timestamp',''))[11:19]} port {e.get('serveur_port')} {e['type']:22} "
          f"{e.get('resultat'):10} {e.get('code_http')} -> {c[0] if c else '-'} {c[1] if c else ''}")
json.dump(ev, open(f"{d}/evenements.json", "w"), ensure_ascii=False, indent=1, default=str)
EOF
echo "[FIN] sorties dans $M"
