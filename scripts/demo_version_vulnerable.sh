#!/usr/bin/env bash
# =============================================================================
# MCP-RachiDAR, 9B.1 : version vulnérable CONNUE, puis mise à jour.
#
# Le serveur de labo (SDK TypeScript officiel v2, cible ts-ordre-barrieres,
# ouvert) ANNONCE l'identité d'un vrai paquet MCP du registre, touché par une
# fiche OSV avec CVE (choisie dans l'extrait datasets/osv-mcp/, pas inventée) :
#   @cyanheads/git-mcp-server, GHSA-3q26-f695-pp76, alias CVE-2025-53107,
#   sévérité déclarée HIGH, corrigée en 2.1.5.
#   1. il annonce la version 2.1.4 (touchée) ;
#   2. arrêté puis relancé à la MÊME adresse, il annonce 2.1.5 (corrigée).
# Le client officiel (SDK Python mcp 2.3.0) liste ses outils à chaque fois.
# Score A : code d'AVANT 9B.1 (commit 26e8dc0, git archive) ; score B : code
# actuel ; même capture. Trafic GÉNÉRÉ PAR NOUS ; identité DÉCLARATIVE : aucune
# règle propre à ce produit, la base OSV fait tout le travail.
# Usage : bash scripts/demo_version_vulnerable.sh   (sortie : mesures/9b1/demo/)
# =============================================================================
set -u
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT"
M="$ROOT/mesures/9b1/demo"
RESEAU="mcp-sentinel-net"
IMG_PY="python:3.12.11-slim"
IMG_NODE="node:22.20.0-bookworm-slim"
IMG_CAPTURE="mcp-sentinel-capture:4.99.4"
NOM="sentinel-version-vuln"
SRV="sentinel-srv-vuln"; CLIENT="sentinel-client-vuln"; IP=172.20.10.48
PY="$HOME/anaconda3/bin/python"
PRODUIT="@cyanheads/git-mcp-server"

nettoyer() {
    docker stop -t 2 capture-vuln "$CLIENT" "$SRV" >/dev/null 2>&1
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

serveur() {   # $1 = version annoncée
    docker run -d --rm --name "$SRV" --network "$RESEAU" --ip $IP --network-alias "$NOM" \
        --memory 256m -v "$ROOT/targets/ts-ordre-barrieres":/app:ro -w /app \
        -e GENERATION=v2 -e AUTH=0 -e PORT=6413 -e NOM="$NOM" \
        -e NOM_ANNONCE="$PRODUIT" -e VERSION_ANNONCEE="$1" "$IMG_NODE" node server.mjs >/dev/null
    for _ in $(seq 1 30); do
        docker exec "$CLIENT" python -c "import socket;socket.create_connection(('$NOM',6413),timeout=2)" \
            >/dev/null 2>&1 && return 0
        sleep 1
    done
    return 1
}

echo "[1/4] Poste client et capture"
docker run -d --rm --name "$CLIENT" --network "$RESEAU" --ip 172.20.30.239 \
    -v "$ROOT/mesures/py-site":/site:ro -e PYTHONPATH=/site "$IMG_PY" sleep 600 >/dev/null
docker run -d --rm --init --name capture-vuln --network "container:$CLIENT" \
    -v "$M/pcap":/p --entrypoint tcpdump "$IMG_CAPTURE" -i eth0 -U -s 0 \
    -w /p/version.pcap 'tcp port 6413' >/dev/null
sleep 2
echo "[2/4] Serveur annonçant $PRODUIT 2.1.4 (touchée)"
serveur 2.1.4 || { echo "[ERREUR] serveur injoignable" >&2; exit 3; }
docker exec "$CLIENT" python -c "$CLIENT_PY" "http://$NOM:6413/mcp" | tee "$M/client_2.1.4.json"
docker stop -t 2 "$SRV" >/dev/null; sleep 3
echo "[3/4] Même adresse, version annoncée 2.1.5 (corrigée)"
serveur 2.1.5 || { echo "[ERREUR] serveur injoignable" >&2; exit 3; }
docker exec "$CLIENT" python -c "$CLIENT_PY" "http://$NOM:6413/mcp" | tee "$M/client_2.1.5.json"
sleep 2
nettoyer
trap - EXIT

echo "[4/4] Score A (code avant 9B.1) puis score B (code actuel), même capture"
rm -rf "$M/analyseur_A" && mkdir -p "$M/analyseur_A"
git archive 26e8dc0 analyzer | tar -x -C "$M/analyseur_A"
CODE='
import io, json, sys, contextlib
sys.path.insert(0, sys.argv[1])
import mcp_fingerprint as m, constats as k
from politique import Politique
d = sys.argv[2]
pol = Politique({"serveurs": [{"nom": "x", "port": 6413, "noms_dns": ["sentinel-version-vuln"]}]})
g = d + "/graphe_" + sys.argv[3] + ".jsonl"; open(g, "w").close()
with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
    ev = m.analyser_pcap(d + "/pcap/version.pcap", chemin_graphlog=g, politique=pol)["alertes"]
gr = [json.loads(l) for l in open(g)]
c = k.construire(ev, gr)
for x in c:
    print("   ", sys.argv[3], x["categorie"], x["probleme"], x["severite"], "cve=" + str(x.get("cve")),
          "|", "; ".join(x["justification"])[:150])
json.dump(c, open(d + "/constats_" + sys.argv[3] + ".json", "w"), ensure_ascii=False, indent=1, default=str)
'
"$PY" -c "$CODE" "$M/analyseur_A/analyzer" "$M" A
"$PY" -c "$CODE" "$ROOT/analyzer" "$M" B
echo "[FIN] sorties dans $M"
