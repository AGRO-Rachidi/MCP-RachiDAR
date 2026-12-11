#!/usr/bin/env bash
# =============================================================================
# MCP-RachiDAR, 9B.5 : un serveur REMPLACÉ par un autre à la même adresse.
#
# Avant 9B.5, un constat était identifié par (adresse, port) : deux logiciels
# différents qui se succèdent au même point d'accès étaient confondus (constaté
# en M9.6 avec s14 et s25). Scénario reproductible :
#   1. serveur MCP Python officiel (cible mcp-2026, ouvert) à 172.20.10.47:6400 ;
#   2. arrêté, puis serveur MCP TypeScript officiel v2 (cible ts-ordre-barrieres,
#      ouvert) à la MÊME adresse, au MÊME port, sous le MÊME nom ;
#   3. le client officiel (SDK Python mcp 2.3.0) liste les outils de chacun.
# Score A : constats SANS identité (comportement d'avant) ; score B : AVEC les
# événements IDENTITE_SERVEUR. Même capture. Trafic GÉNÉRÉ PAR NOUS.
# Usage : bash scripts/demo_serveur_remplace.sh   (sortie : mesures/9b5/remplace/)
# =============================================================================
set -u
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT"
M="$ROOT/mesures/9b5/remplace"
RESEAU="mcp-sentinel-net"
IMG_PY="python:3.12.11-slim"
IMG_NODE="node:22.20.0-bookworm-slim"
IMG_CAPTURE="mcp-sentinel-capture:4.99.4"
IMG_SRV_PY="mcp-sentinel-lab-target-mcp-2026"
NOM="sentinel-target-mcp-2026"
SRV="sentinel-remplace"; CLIENT="sentinel-client-remplace"; IP=172.20.10.47
PY="$HOME/anaconda3/bin/python"

nettoyer() {
    docker stop -t 2 capture-remplace "$CLIENT" "$SRV" >/dev/null 2>&1
    docker run --rm -v "$M":/d alpine:3.20.3 chown -R "$(id -u):$(id -g)" /d >/dev/null 2>&1
}
trap nettoyer EXIT
ko=$(awk '/MemAvailable/{print $2}' /proc/meminfo)
[ "$ko" -lt 1048576 ] && { echo "[ARRET] memoire < 1 Go" >&2; exit 2; }
rm -rf "$M" && mkdir -p "$M/pcap" && chmod 777 "$M/pcap"

CLIENT_PY='
import asyncio, json, sys
from mcp import Client
async def main(url):
    async with Client(url, mode="auto") as c:
        t = await c.list_tools()
        return {"outils": sorted(x.name for x in t.tools)}
print(json.dumps(asyncio.run(main(sys.argv[1]))))'

attendre() {
    for _ in $(seq 1 30); do
        docker exec "$CLIENT" python -c "import socket;socket.create_connection(('$NOM',6400),timeout=2)" \
            >/dev/null 2>&1 && return 0
        sleep 1
    done
    return 1
}

echo "[1/4] Poste client et capture"
docker run -d --rm --name "$CLIENT" --network "$RESEAU" --ip 172.20.30.242 \
    -v "$ROOT/mesures/py-site":/site:ro -e PYTHONPATH=/site "$IMG_PY" sleep 600 >/dev/null
docker run -d --rm --init --name capture-remplace --network "container:$CLIENT" \
    -v "$M/pcap":/p --entrypoint tcpdump "$IMG_CAPTURE" -i eth0 -U -s 0 \
    -w /p/remplace.pcap 'tcp port 6400' >/dev/null
sleep 2

echo "[2/4] Premier serveur : SDK Python officiel"
docker run -d --rm --name "$SRV" --network "$RESEAU" --ip $IP --network-alias "$NOM" \
    --memory 256m "$IMG_SRV_PY" >/dev/null
attendre || { echo "[ERREUR] serveur Python injoignable" >&2; exit 3; }
docker exec "$CLIENT" python -c "$CLIENT_PY" "http://$NOM:6400/mcp" | tee "$M/client_1.json"
docker stop -t 2 "$SRV" >/dev/null; sleep 3

echo "[3/4] Second serveur, MÊME adresse et MÊME nom : SDK TypeScript officiel v2"
docker run -d --rm --name "$SRV" --network "$RESEAU" --ip $IP --network-alias "$NOM" \
    --memory 256m -v "$ROOT/targets/ts-ordre-barrieres":/app:ro -w /app \
    -e GENERATION=v2 -e AUTH=0 -e PORT=6400 -e NOM="$NOM" "$IMG_NODE" node server.mjs >/dev/null
attendre || { echo "[ERREUR] serveur TypeScript injoignable" >&2; exit 3; }
docker exec "$CLIENT" python -c "$CLIENT_PY" "http://$NOM:6400/mcp" | tee "$M/client_2.json"
sleep 2
nettoyer
trap - EXIT

echo "[4/4] Score A (sans identité) puis score B (avec identité), même capture"
"$PY" - "$M" <<'EOF'
import io, json, sys, contextlib
sys.path.insert(0, "analyzer")
import mcp_fingerprint as m, constats as k
from politique import Politique
d = sys.argv[1]
pol = Politique({"serveurs": [{"nom": "x", "port": 6400, "noms_dns": ["sentinel-target-mcp-2026"]}]})
g = f"{d}/graphe.jsonl"; open(g, "w").close()
with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
    ev = m.analyser_pcap(f"{d}/pcap/remplace.pcap", chemin_graphlog=g, politique=pol)["alertes"]
gr = [json.loads(l) for l in open(g)]
print("identités vues :", [{c: v for c, v in x.items() if c in ("nom", "version", "empreinte_outils")}
                           for x in gr if x["evenement"] == "IDENTITE_SERVEUR"])
# Score A ÉQUITABLE : même graphe (outils), SANS les événements d'identité.
sans_identite = [x for x in gr if x["evenement"] != "IDENTITE_SERVEUR"]
for nom, c in (("A", k.construire(ev, sans_identite)), ("B", k.construire(ev, gr))):
    print(f"{nom} :")
    for x in c:
        print(f"   {x['categorie']:13} {x['probleme']:22} {x['severite']:8} outils={x['outils_listes']} "
              f"identite={x.get('identite')} {x['justification'] if x['probleme'] == 'SERVEUR_REMPLACE' else ''}")
    json.dump(c, open(f"{d}/constats_{nom}.json", "w"), ensure_ascii=False, indent=1, default=str)
EOF
echo "[FIN] sorties dans $M"
