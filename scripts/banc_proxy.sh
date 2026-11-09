#!/usr/bin/env bash
# =============================================================================
# MCP-SENTINEL : banc « proxy inverse TLS » (M8.2).
#
# Fait passer le MÊME trafic devant trois points d'observation :
#   1. le journal du proxy nginx qui termine le TLS (analyzer/proxy_parser.py) ;
#   2. le segment client -> proxy, CHIFFRÉ (port 443) : ce que voit une sonde
#      réseau placée devant le proxy (Zeek et sonde PCAP) ;
#   3. le segment proxy -> serveur, EN CLAIR (port 6400) : ce que voit une sonde
#      placée derrière le point de terminaison TLS.
#
# Le certificat auto-signé du labo (clé privée) est créé dans mesures/, jamais
# versionné. La politique du labo n'est pas modifiée : on en écrit une COPIE qui
# déclare en plus le nom public du service (mcp-2026.lab), comme le ferait un
# vrai déploiement derrière un proxy.
#
# Garde-fous : mémoire >= 1 Go, une seule cible (mcp-2026) + le proxy, conteneurs
# jetables, nettoyage dans tous les cas. Tout reste sur mcp-sentinel-net.
# Usage : bash scripts/banc_proxy.sh   (sorties dans mesures/m8.2/)
#   NGINX_CONF=proxy/nginx/nginx-durci.conf SORTIE=mesures/m9.0-durci bash scripts/banc_proxy.sh
#   PROXY=envoy PROXY_CONF=proxy/envoy/envoy.yaml SORTIE=mesures/m9.0-envoy bash scripts/banc_proxy.sh
#   (M9.0 : même banc, proxy nginx ou Envoy, configuration et sortie au choix)
# =============================================================================
set -uo pipefail
cd "$(dirname "$0")/.."
ROOT="$PWD"
SORTIE_REL="${SORTIE:-mesures/m8.2}"
M="$ROOT/$SORTIE_REL"
# Proxy testé : nginx (défaut) ou envoy. PROXY_CONF remplace NGINX_CONF, qui
# reste accepté pour compatibilité.
PROXY_TYPE="${PROXY:-nginx}"
if [ "$PROXY_TYPE" = envoy ]; then
    PROXY_CONF="${PROXY_CONF:-proxy/envoy/envoy.yaml}"
    IMG_PROXY="envoyproxy/envoy:v1.34.1"
    MONTAGES=(-v "$ROOT/$PROXY_CONF":/etc/envoy/envoy.yaml:ro
              -v "$M/certs":/etc/envoy/certs:ro -v "$M/logs":/var/log/envoy)
else
    PROXY_CONF="${PROXY_CONF:-${NGINX_CONF:-proxy/nginx/nginx.conf}}"
    IMG_PROXY="nginx:1.27.3-alpine"
    MONTAGES=(-v "$ROOT/$PROXY_CONF":/etc/nginx/nginx.conf:ro
              -v "$M/certs":/etc/nginx/certs:ro -v "$M/logs":/var/log/nginx)
fi
RESEAU="mcp-sentinel-net"
IMG_PY="python:3.12.11-slim"
IMG_CAPTURE="mcp-sentinel-capture:4.99.4"
PROXY="sentinel-proxy-mcp"
CLIENT="sentinel-client-proxy"
NOM_PUBLIC="mcp-2026.lab"

nettoyer() {
    docker stop -t 2 capture-tls capture-clair "$CLIENT" >/dev/null 2>&1
    docker stop -t 5 "$PROXY" >/dev/null 2>&1
    docker stop -t 3 sentinel-target-mcp-2026 >/dev/null 2>&1
    # Fichiers écrits en root par les conteneurs : rendus à l'utilisateur, sans sudo.
    docker run --rm -v "$M":/d alpine:3.20.3 chown -R "$(id -u):$(id -g)" /d >/dev/null 2>&1
}
trap nettoyer EXIT

dispo_ko=$(awk '/MemAvailable/{print $2}' /proc/meminfo)
[ "$dispo_ko" -lt 1048576 ] && { echo "[ARRET] memoire < 1 Go" >&2; exit 2; }

rm -rf "$M" && mkdir -p "$M"/{certs,logs,pcap}
chmod 777 "$M/logs" "$M/pcap"

echo "[1/7] Certificat auto-signé du labo ($NOM_PUBLIC), dans mesures/ (non versionné)"
docker run --rm --user "$(id -u):$(id -g)" -v "$M/certs":/c "$IMG_PY" \
    openssl req -x509 -newkey rsa:2048 -nodes -days 30 -subj "/CN=$NOM_PUBLIC" \
    -addext "subjectAltName=DNS:$NOM_PUBLIC" \
    -keyout /c/lab.key -out /c/lab.crt >/dev/null 2>&1
chmod 644 "$M/certs/lab.key"   # lisible par nginx dans le conteneur (labo seulement)

echo "[2/7] Copie de la politique avec le nom public déclaré"
"$HOME/anaconda3/bin/python" - "$ROOT/policy/mcp_autorises.yml" "$M/politique_proxy.yml" "$NOM_PUBLIC" <<'EOF'
import sys
src, dst, nom = sys.argv[1:4]
lignes = open(src, encoding="utf-8").read().split("\n")
i = lignes.index("      - sentinel-target-mcp-2026")
lignes.insert(i + 1, f"      - {nom}   # nom public derriere le proxy (banc M8.2)")
open(dst, "w", encoding="utf-8").write("\n".join(lignes))
EOF

echo "[3/7] Cible target-mcp-2026"
docker compose up -d target-mcp-2026 2>&1 | grep -i error && { echo "[ARRET] cible non demarree" >&2; exit 4; }
pret=0
for _ in $(seq 1 15); do
    docker run --rm --network "$RESEAU" "$IMG_PY" python -c \
      "import socket;socket.create_connection(('sentinel-target-mcp-2026',6400),timeout=2)" \
      >/dev/null 2>&1 && { pret=1; break; }
    sleep 2
done
[ "$pret" = 1 ] || { echo "[ARRET] cible injoignable" >&2; exit 4; }

echo "[4/7] Proxy $PROXY_TYPE (TLS, $PROXY_CONF) devant la cible, alias $NOM_PUBLIC"
docker run -d --rm --name "$PROXY" --network "$RESEAU" --ip 172.20.30.20 \
    --network-alias "$NOM_PUBLIC" "${MONTAGES[@]}" "$IMG_PROXY" >/dev/null
sleep 4
# nginx écrit ses erreurs dans son fichier, pas sur la sortie Docker. On
# vérifie que le conteneur tourne ET que son port TLS répond.
if [ -z "$(docker ps -q -f name="^${PROXY}$")" ] || ! docker run --rm --network "$RESEAU" \
      "$IMG_PY" python -c "import socket;socket.create_connection(('$NOM_PUBLIC',443),timeout=3)" \
      >/dev/null 2>&1; then
    echo "[ARRET] proxy $PROXY_TYPE indisponible :" >&2
    cat "$M/logs/error.log" 2>/dev/null >&2; docker logs "$PROXY" 2>&1 | tail -20 >&2; exit 3
fi

echo "[5/7] Captures des deux segments, sur l'espace réseau du proxy"
docker run -d --rm --init --name capture-tls --network "container:$PROXY" \
    -v "$M/pcap":/p --entrypoint tcpdump "$IMG_CAPTURE" -i eth0 -U -s 0 \
    -w /p/tls.pcap "tcp port 443" >/dev/null
docker run -d --rm --init --name capture-clair --network "container:$PROXY" \
    -v "$M/pcap":/p --entrypoint tcpdump "$IMG_CAPTURE" -i eth0 -U -s 0 \
    -w /p/clair.pcap "tcp port 6400" >/dev/null
sleep 3

echo "[6/7] Scénarios à travers le proxy (client 172.20.30.251)"
docker run --rm --name "$CLIENT" --network "$RESEAU" --ip 172.20.30.251 \
    -v "$ROOT/scripts":/s:ro -v "$ROOT/mesures/py-site":/site:ro \
    -v "$M/certs":/certs:ro -v "$M":/sortie -e PYTHONPATH=/site \
    -e SSL_CERT_FILE=/certs/lab.crt -w /s "$IMG_PY" \
    python proxy_scenarios.py "https://$NOM_PUBLIC" /certs/lab.crt /sortie 2>&1 | tail -3
# (pas de python -I ici : le mode isolé ignorerait PYTHONPATH, donc le SDK mcp)
sleep 2

echo "[7/7] Arrêt des captures et du proxy (vidage des journaux)"
nettoyer
trap - EXIT
# Zeek avec notre paquet sur chaque segment. Sur le segment chiffré, Zeek ne
# produit pas de http.log (seulement ssl.log et conn.log) : on crée alors un
# http.log vide, pour que l'analyse constate « aucune » au lieu de « non mesuré ».
for seg in tls clair; do
    mkdir -p "$M/zeek/$seg"
    docker run --rm --user "$(id -u):$(id -g)" -v "$ROOT:/data:ro" \
        -v "$M/zeek/$seg:/out" -w /out zeek/zeek:9.0.0 \
        zeek -C -r "/data/$SORTIE_REL/pcap/$seg.pcap" /data/zeek-mcp-sentinel/scripts \
        LogAscii::use_json=T >/dev/null 2>&1
    [ -f "$M/zeek/$seg/http.log" ] || : > "$M/zeek/$seg/http.log"
done
ls -la "$M/pcap" "$M/logs"
echo "[FIN] sorties dans $M ; tableau : python scripts/analyser_proxy.py"
