#!/usr/bin/env bash
# =============================================================================
# MCP-RachiDAR : démonstration M9.2, usage de serveurs MCP PUBLICS connus.
#
# Tout reste dans mcp-sentinel-net. Des noms RÉELS de points d'accès du
# registre MCP officiel sont SIMULÉS : un serveur DNS DU LABO
# (scripts/dns_labo.py, bibliothèque standard) les fait pointer vers un
# conteneur du labo, répond NXDOMAIN pour tout le reste et ne relaie JAMAIS
# rien. Le client l'utilise comme DNS : ses requêtes partent de SA vraie
# adresse, comme sur un vrai réseau. Contrôle final : aucune trame émise par le
# client hors du labo, tous protocoles confondus.
#
# Le client (GÉNÉRÉ PAR NOUS) :
#   1. se connecte en TLS à un nom ÉVOCATEUR du registre (« mcp » dans le nom) ;
#   2. se connecte en TLS à un nom GÉNÉRIQUE du registre ;
#   3. résout seulement (DNS, sans connexion) un second nom évocateur ;
#   4. se connecte en TLS à un nom absent du registre (témoin négatif).
# Usage : bash scripts/demo_registre.sh datasets/registre-mcp/instantane-AAAA-MM-JJ.json
# =============================================================================
set -u
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT"
INSTANTANE="${1:?instantané du registre attendu}"
SORTIE_REL="mesures/m9.2"
M="$ROOT/$SORTIE_REL"
RESEAU="mcp-sentinel-net"
IMG_PY="python:3.12.11-slim"
IMG_CAPTURE="mcp-sentinel-capture:4.99.4"
IMG_SERVEUR="mcp-sentinel-lab-target-mcp-2026-protege"
SERVEUR="sentinel-mcp-public-simule"
DNS="sentinel-dns-labo"
CLIENT="sentinel-client-m92"
PY="$HOME/anaconda3/bin/python"
TEMOIN="intranet.exemple.test"      # absent du registre (RFC 6761 : .test réservé)

nettoyer() {
    docker stop -t 2 capture-m92-eth "$CLIENT" "$SERVEUR" "$DNS" >/dev/null 2>&1
    docker run --rm -v "$M":/d alpine:3.20.3 chown -R "$(id -u):$(id -g)" /d >/dev/null 2>&1
}
trap nettoyer EXIT
ko=$(awk '/MemAvailable/{print $2}' /proc/meminfo)
echo "    mémoire disponible : $((ko / 1024)) Mo"
[ "$ko" -lt 1048576 ] && { echo "[ARRET] memoire < 1 Go" >&2; exit 2; }

rm -rf "$M" && mkdir -p "$M"/{certs,pcap,zeek}
chmod 777 "$M/pcap"

echo "[1/6] Choix DÉTERMINISTE des noms dans l'instantané (ordre alphabétique)"
"$PY" - "$INSTANTANE" "$M/noms.env" <<'EOF'
import json, sys
sys.path.insert(0, "analyzer")
import registre_mcp as rm
r = rm.Registre.charger(sys.argv[1])
# Noms à un seul serveur, sans tiret bas (alias Docker valides), triés : premier
# et deuxième évocateurs, premier générique.
simples = sorted(h for h, v in r.hotes.items() if len(v) == 1 and "_" not in h)
evoc = [h for h in simples if "mcp" in h]
gene = [h for h in simples if "mcp" not in h]
with open(sys.argv[2], "w") as f:
    f.write(f"EVOC1={evoc[0]}\nEVOC2={evoc[1]}\nGENE={gene[0]}\n")
print(f"    évocateur 1 : {evoc[0]}  ({sorted(r.hotes[evoc[0]])[0]})")
print(f"    évocateur 2 : {evoc[1]}  ({sorted(r.hotes[evoc[1]])[0]}), DNS seulement")
print(f"    générique   : {gene[0]}  ({sorted(r.hotes[gene[0]])[0]})")
EOF
. "$M/noms.env"

echo "[2/6] Certificat du labo pour ces noms (mesures/, non versionné)"
docker run --rm --user "$(id -u):$(id -g)" -v "$M/certs":/c "$IMG_PY" \
    openssl req -x509 -newkey rsa:2048 -nodes -days 30 -subj "/CN=$EVOC1" \
    -addext "subjectAltName=DNS:$EVOC1,DNS:$EVOC2,DNS:$GENE,DNS:$TEMOIN" \
    -keyout /c/lab.key -out /c/lab.crt >/dev/null 2>&1
chmod 644 "$M/certs/lab.key"

echo "[3/6] « Serveur public » SIMULÉ dans le labo, et DNS du labo pour ses noms"
docker run -d --rm --name "$SERVEUR" --network "$RESEAU" --ip 172.20.10.60 \
    --memory 256m -v "$M/certs":/certs:ro "$IMG_SERVEUR" >/dev/null
docker run -d --rm --name "$DNS" --network "$RESEAU" --ip 172.20.10.53 --memory 64m \
    -v "$ROOT/scripts":/s:ro "$IMG_PY" python /s/dns_labo.py 172.20.10.60 \
    "$EVOC1" "$EVOC2" "$GENE" "$TEMOIN" >/dev/null
for _ in $(seq 1 15); do
    docker run --rm --network "$RESEAU" "$IMG_PY" python -c \
      "import socket;socket.create_connection(('172.20.10.60',6402),timeout=2)" >/dev/null 2>&1 \
      && break
    sleep 2
done

echo "[4/6] Client (généré par nous), DNS = serveur DNS du labo, capturé"
docker run -d --rm --name "$CLIENT" --network "$RESEAU" --ip 172.20.30.240 \
    --dns 172.20.10.53 -v "$ROOT/mesures/py-site":/site:ro -v "$M/certs":/certs:ro \
    -v "$M":/sortie -e PYTHONPATH=/site -e SSL_CERT_FILE=/certs/lab.crt \
    "$IMG_PY" sleep 300 >/dev/null
docker run -d --rm --init --name capture-m92-eth --network "container:$CLIENT" \
    -v "$M/pcap":/p --entrypoint tcpdump "$IMG_CAPTURE" -i eth0 -U -s 0 -w /p/eth0.pcap >/dev/null
sleep 3
docker exec -i -e EVOC1="$EVOC1" -e EVOC2="$EVOC2" -e GENE="$GENE" -e TEMOIN="$TEMOIN" \
    "$CLIENT" python - <<'EOF'
import asyncio, json, os, socket, ssl, time, urllib.request
journal = open("/sortie/trafic_client.jsonl", "a")
def noter(etape, res):
    journal.write(json.dumps({"t": time.time(), "etape": etape, "resultat": res}) + "\n")
async def client_officiel(nom):
    from mcp import Client
    try:
        async with Client(f"https://{nom}:6402/mcp", mode="auto") as c:
            await c.list_tools()
        noter(f"TLS {nom}", "INATTENDU : accès accordé")
    except Exception as exc:
        noter(f"TLS {nom}", f"refusé comme prévu ({type(exc).__name__})")
asyncio.run(client_officiel(os.environ["EVOC1"])); time.sleep(1)
asyncio.run(client_officiel(os.environ["GENE"])); time.sleep(1)
noter(f"DNS {os.environ['EVOC2']}", socket.gethostbyname(os.environ["EVOC2"])); time.sleep(1)
try:
    ctx = ssl.create_default_context(cafile="/certs/lab.crt")
    urllib.request.urlopen(f"https://{os.environ['TEMOIN']}:6402/", context=ctx, timeout=5)
except Exception as exc:
    noter(f"TLS {os.environ['TEMOIN']} (témoin)", f"{type(exc).__name__}")
EOF
sleep 2
MAC_CLIENT=$(docker inspect -f '{{range .NetworkSettings.Networks}}{{.MacAddress}}{{end}}' "$CLIENT")
nettoyer
trap - EXIT
cat "$M/trafic_client.jsonl"

echo "[5/6] Zeek sur la capture du poste (IPv4 seulement : le pont Docker relaie aussi"
echo "      des annonces mDNS IPv6 de la machine hôte, qui ne concernent pas le client)"
docker run --rm --user "$(id -u):$(id -g)" -v "$ROOT:/data:ro" -v "$M/zeek:/out" \
    -w /out zeek/zeek:9.0.0 zeek -C -f ip -r "/data/$SORTIE_REL/pcap/eth0.pcap" \
    LogAscii::use_json=T >/dev/null 2>&1
ls "$M/zeek"

echo "[6/6] Correspondance avec le registre (Zeek, puis PCAP), liste blanche, contrôle de sortie"
"$PY" analyzer/registre_mcp.py -r "$INSTANTANE" --ssl-log "$M/zeek/ssl.log" \
    --dns-log "$M/zeek/dns.log" -l "$M/alertes_zeek.jsonl"
"$PY" analyzer/registre_mcp.py -r "$INSTANTANE" --pcap "$M/pcap/eth0.pcap" \
    -l "$M/alertes_pcap.jsonl"
printf 'mcp_externes_autorises:\n  - %s\n' "$GENE" > "$M/politique_liste_blanche.yml"
"$PY" analyzer/registre_mcp.py -r "$INSTANTANE" --ssl-log "$M/zeek/ssl.log" \
    --dns-log "$M/zeek/dns.log" -p "$M/politique_liste_blanche.yml" \
    -l "$M/alertes_liste_blanche.jsonl"
# Trames ÉMISES par le client (son adresse MAC), hors ARP, vers autre chose que
# le labo en IPv4 : doit être 0, IPv6 compris.
docker run --rm -v "$M/pcap":/p --entrypoint tcpdump "$IMG_CAPTURE" -nr /p/eth0.pcap \
    "ether src $MAC_CLIENT and not arp and not (ip and dst net 172.20.0.0/16)" 2>/dev/null \
    | wc -l | sed 's/^/    trames émises par le client hors du labo : /'
docker run --rm -v "$M/pcap":/p --entrypoint tcpdump "$IMG_CAPTURE" -nr /p/eth0.pcap \
    "ether src $MAC_CLIENT" 2>/dev/null | wc -l | sed 's/^/    trames émises par le client au total : /'
docker run --rm -v "$M/pcap":/p --entrypoint tcpdump "$IMG_CAPTURE" -nr /p/eth0.pcap \
    "not ether src $MAC_CLIENT and not ip" 2>/dev/null | wc -l \
    | sed 's/^/    trames non IPv4 reçues d autres émetteurs (mDNS de l hôte, ARP...) : /'
echo "[FIN] sorties dans $M"
