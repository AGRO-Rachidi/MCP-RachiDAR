#!/usr/bin/env bash
# =============================================================================
# MCP-RachiDAR : M9.7, point j. Limite du rebinding DNS face à HTTPS.
#
# Question : un serveur MCP servi en HTTPS, avec un certificat au nom LÉGITIME,
# est-il à l'abri du rebinding DNS côté navigateur ?
# Idée : dans un rebinding, le navigateur croit parler au domaine de
# l'attaquant ; il vérifie donc le certificat contre CE nom. Le serveur légitime
# présente un certificat à SON nom : la poignée de main TLS échoue avant toute
# requête HTTP.
# Méthode (sans navigateur, règle du projet) : curl applique la même
# vérification du nom du certificat. Trois essais contre la cible
# mcp-2026-protege (HTTPS, certificat du labo au nom
# sentinel-target-mcp-2026-protege) :
#   1. nom légitime : TLS réussit, puis 401 (pas de jeton) ;
#   2. nom de l'attaquant résolu vers l'IP du serveur (--resolve = rebinding) :
#      échec TLS attendu, aucune requête HTTP ;
#   3. idem en désactivant la vérification (-k, ce qu'un navigateur ne fait pas
#      en silence) : la requête arrive et le serveur la refuse. Prédit : 421
#      (Host) ; OBSERVÉ le 2026-11-12 : 401, la barrière d'authentification de
#      ce serveur passe AVANT le contrôle du Host.
# La poignée de main est capturée : on regarde ce que la sonde PASSIVE en voit
# (le nom demandé, SNI). Trafic GÉNÉRÉ PAR NOUS, réseau du labo uniquement.
# Usage : bash scripts/verifier_rebinding_https.sh   (sortie : mesures/m9.7/rebinding_https/)
# =============================================================================
set -u
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT"
M="$ROOT/mesures/m9.7/rebinding_https"
RESEAU="mcp-sentinel-net"
NOM="sentinel-target-mcp-2026-protege"
IP="172.20.10.43"
FAUX="mcp-rebind.attaquant.invalid"       # domaine de l'attaquant (fictif, .invalid)
IMG_CURL="curlimages/curl:8.10.1"
IMG_CAPTURE="mcp-sentinel-capture:4.99.4"
CLIENT="sentinel-client-rebind-https"
CORPS='{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-11-25","capabilities":{},"clientInfo":{"name":"labo","version":"0"}}}'

nettoyer() {
    docker stop -t 2 capture-rebind "$CLIENT" >/dev/null 2>&1
    docker run --rm -v "$M":/d alpine:3.20.3 chown -R "$(id -u):$(id -g)" /d >/dev/null 2>&1
}
trap nettoyer EXIT
ko=$(awk '/MemAvailable/{print $2}' /proc/meminfo)
echo "    mémoire disponible : $((ko / 1024)) Mo"
[ "$ko" -lt 1048576 ] && { echo "[ARRET] memoire < 1 Go" >&2; exit 2; }
mkdir -p "$M/pcap" && chmod 777 "$M/pcap"

echo "[1/4] Cible protégée (HTTPS, certificat au nom légitime)"
docker compose up -d target-mcp-2026-protege >/dev/null || exit 3
for _ in $(seq 1 20); do
    docker run --rm --network "$RESEAU" "$IMG_CURL" -s -o /dev/null -k \
        "https://$IP:6402/" >/dev/null 2>&1 && break
    sleep 2
done

echo "[2/4] Poste client et capture de ses échanges"
docker run -d --rm --name "$CLIENT" --network "$RESEAU" --ip 172.20.30.244 \
    -v "$ROOT/mesures/m9.1/certs/lab.crt":/ca.crt:ro --entrypoint sleep "$IMG_CURL" 120 >/dev/null
docker run -d --rm --init --name capture-rebind --network "container:$CLIENT" \
    -v "$M/pcap":/p --entrypoint tcpdump "$IMG_CAPTURE" -i eth0 -U -s 0 \
    -w /p/rebinding_https.pcap 'tcp port 6402' >/dev/null
sleep 3

essai() {   # $1 = étiquette, puis les options de curl
    local e="$1"; shift
    local sortie code
    sortie=$(docker exec "$CLIENT" curl -s -S -o /dev/null -w '%{http_code}' --max-time 10 \
        -X POST -H 'Content-Type: application/json' \
        -H 'Accept: application/json, text/event-stream' -d "$CORPS" "$@" 2>&1)
    code=$?
    printf '{"essai":"%s","code_sortie_curl":%d,"sortie":"%s"}\n' "$e" "$code" \
        "$(printf '%s' "$sortie" | tr '"\n' "' ")" | tee -a "$M/essais.jsonl"
}
: > "$M/essais.jsonl"
echo "[3/4] Trois essais"
essai "1 nom legitime, certificat verifie" --cacert /ca.crt "https://$NOM:6402/mcp"
essai "2 rebinding (nom attaquant -> IP serveur), certificat verifie" --cacert /ca.crt \
    --resolve "$FAUX:6402:$IP" "https://$FAUX:6402/mcp"
essai "3 rebinding, verification desactivee (-k)" -k \
    --resolve "$FAUX:6402:$IP" "https://$FAUX:6402/mcp"
sleep 2
nettoyer
trap - EXIT

echo "[4/4] Ce que voit une sonde passive : noms demandés dans la poignée de main (SNI)"
# Lecture du SNI directement dans les octets du ClientHello (structure fixée par
# la norme TLS, RFC 8446 section 4.1.2, et RFC 6066 pour l'extension server_name) :
# scapy ne décode le TLS que sur le port 443, notre cible écoute sur 6402.
"$HOME/anaconda3/bin/python" - "$M/pcap/rebinding_https.pcap" <<'EOF2' | tee "$M/sni_observes.txt"
import struct, sys
from collections import Counter
from scapy.all import rdpcap, IP, TCP, Raw

def sni(d):
    """Nom demandé (SNI) d'un enregistrement TLS ClientHello, ou None."""
    if len(d) < 6 or d[0] != 0x16 or d[5] != 0x01:     # handshake, ClientHello
        return None
    i = 5 + 4 + 2 + 32                                  # en-têtes, version, aléa
    i += 1 + d[i]                                       # identifiant de session
    i += 2 + struct.unpack(">H", d[i:i + 2])[0]         # suites de chiffrement
    i += 1 + d[i]                                       # méthodes de compression
    fin = i + 2 + struct.unpack(">H", d[i:i + 2])[0]; i += 2
    while i + 4 <= fin:
        typ, lg = struct.unpack(">HH", d[i:i + 4]); i += 4
        if typ == 0:                                    # server_name
            n = struct.unpack(">H", d[i + 3:i + 5])[0]
            return d[i + 5:i + 5 + n].decode()
        i += lg
    return None

vus = Counter()
for p in rdpcap(sys.argv[1]):
    if p.haslayer(TCP) and p.haslayer(Raw):
        nom = sni(bytes(p[Raw].load))
        if nom is not None:
            vus[(p[IP].dst, nom)] += 1
for (dst, nom), n in sorted(vus.items()):
    print(f"{n} ClientHello vers {dst} : SNI = {nom}")
EOF2
echo "[FIN] sorties dans $M (la cible reste démarrée : docker compose stop target-mcp-2026-protege)"
