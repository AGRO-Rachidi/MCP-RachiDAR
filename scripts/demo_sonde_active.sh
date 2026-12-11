#!/usr/bin/env bash
# =============================================================================
# MCP-RachiDAR : démonstration M9.1, sonde PASSIVE puis sonde ACTIVE.
#
# Question : que voit la sonde passive d'un serveur MCP en HTTPS sans proxy,
# et la sonde active comble-t-elle ce trou SANS contourner l'authentification ?
#
# Déroulé (tout dans mcp-sentinel-net, aucune machine extérieure contactée) :
#   1. certificat auto-signé de la cible protégée (dans mesures/, non versionné) ;
#   2. deux cibles : target-mcp-2026 (HTTP) et target-mcp-2026-protege (HTTPS,
#      OAuth) ; plus un service HTTP NON MCP jetable (python -m http.server) ;
#   3. trafic ordinaire d'un vrai client officiel (GÉNÉRÉ PAR NOUS), capturé ;
#   4. Zeek + notre paquet sur cette capture : alertes de la sonde PASSIVE ;
#   5. sonde ACTIVE à partir des candidats passifs (conn.log, ssl.log,
#      alertes), plus trois cibles de contrôle : port fermé, adresse absente,
#      adresse HORS PLAGE (192.0.2.10, TEST-NET-1, RFC 5737) qui doit être
#      refusée sans qu'aucun paquet ne parte ; ses paquets sont capturés ;
#   6. balayage périodique (un cycle) d'une petite plage, sans candidat passif.
#
# Usage : bash scripts/demo_sonde_active.sh    (sortie : mesures/m9.1/)
# =============================================================================
set -u
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT"
SORTIE_REL="mesures/m9.1"
M="$ROOT/$SORTIE_REL"
RESEAU="mcp-sentinel-net"
IMG_PY="python:3.12.11-slim"
IMG_CAPTURE="mcp-sentinel-capture:4.99.4"
CLIENT="sentinel-client-m91"
SONDE="sentinel-sonde-active"
NONMCP="sentinel-non-mcp"
PROTEGE="sentinel-target-mcp-2026-protege"
PY="$HOME/anaconda3/bin/python"

nettoyer() {
    docker stop -t 2 capture-passif capture-actif "$CLIENT" "$SONDE" "$NONMCP" >/dev/null 2>&1
    docker stop -t 3 sentinel-target-mcp-2026 "$PROTEGE" >/dev/null 2>&1
    # Fichiers écrits en root par les conteneurs : rendus à l'utilisateur, sans sudo.
    docker run --rm -v "$M":/d alpine:3.20.3 chown -R "$(id -u):$(id -g)" /d >/dev/null 2>&1
}
trap nettoyer EXIT

memoire() {   # garde-fou machine : arrêt sous 1 Go disponible
    local ko; ko=$(awk '/MemAvailable/{print $2}' /proc/meminfo)
    echo "    mémoire disponible : $((ko / 1024)) Mo"
    [ "$ko" -lt 1048576 ] && { echo "[ARRET] memoire < 1 Go" >&2; exit 2; }
}

attendre_port() {   # $1 hôte, $2 port : jusqu'à 30 s
    for _ in $(seq 1 15); do
        docker run --rm --network "$RESEAU" "$IMG_PY" python -c \
          "import socket;socket.create_connection(('$1',$2),timeout=2)" >/dev/null 2>&1 && return 0
        sleep 2
    done
    return 1
}

memoire
rm -rf "$M" && mkdir -p "$M"/{certs,pcap,zeek/passif,zeek/actif}
chmod 777 "$M/pcap"

echo "[1/7] Certificat auto-signé de la cible protégée (mesures/, non versionné)"
docker run --rm --user "$(id -u):$(id -g)" -v "$M/certs":/c "$IMG_PY" \
    openssl req -x509 -newkey rsa:2048 -nodes -days 30 -subj "/CN=$PROTEGE" \
    -addext "subjectAltName=DNS:$PROTEGE" \
    -keyout /c/lab.key -out /c/lab.crt >/dev/null 2>&1
chmod 644 "$M/certs/lab.key"   # lisible dans le conteneur (labo seulement)

echo "[2/7] Deux cibles et un service non MCP"
docker compose up -d target-mcp-2026 target-mcp-2026-protege 2>&1 | grep -i error \
    && { echo "[ARRET] cibles non demarrees" >&2; exit 4; }
docker run -d --rm --name "$NONMCP" --network "$RESEAU" --ip 172.20.10.50 \
    --memory 64m "$IMG_PY" python -m http.server 8080 >/dev/null
attendre_port sentinel-target-mcp-2026 6400 && attendre_port "$PROTEGE" 6402 \
    && attendre_port 172.20.10.50 8080 || { echo "[ARRET] cible injoignable" >&2; exit 4; }
memoire

echo "[3/7] Trafic ordinaire du vrai client officiel (généré par nous), capturé"
docker run -d --rm --name "$CLIENT" --network "$RESEAU" --ip 172.20.30.250 \
    -v "$ROOT/scripts":/s:ro -v "$ROOT/mesures/py-site":/site:ro \
    -v "$M/certs":/certs:ro -v "$M":/sortie -e PYTHONPATH=/site \
    -e SSL_CERT_FILE=/certs/lab.crt -w /s "$IMG_PY" sleep 300 >/dev/null
docker run -d --rm --init --name capture-passif --network "container:$CLIENT" \
    -v "$M/pcap":/p --entrypoint tcpdump "$IMG_CAPTURE" -i eth0 -U -s 0 \
    -w /p/passif.pcap tcp >/dev/null
sleep 3
docker exec "$CLIENT" python client_trafic_m91.py /sortie/trafic_client.jsonl
sleep 2
docker stop -t 2 capture-passif "$CLIENT" >/dev/null 2>&1
cat "$M/trafic_client.jsonl"

echo "[4/7] Sonde PASSIVE : Zeek + paquet MCP-RachiDAR sur la capture"
docker run --rm --user "$(id -u):$(id -g)" -v "$ROOT:/data:ro" \
    -v "$M/zeek/passif:/out" -w /out zeek/zeek:9.0.0 \
    zeek -C -r "/data/$SORTIE_REL/pcap/passif.pcap" /data/zeek-mcp-rachidar/scripts \
    LogAscii::use_json=T >/dev/null 2>&1
touch "$M/zeek/passif/http.log" "$M/zeek/passif/ssl.log"
"$PY" analyzer/zeek_parser.py "$M/zeek/passif/http.log" -p policy/mcp_autorises.yml \
    -l "$M/alertes_passives.jsonl" 2>&1 | tail -12

echo "[5/7] Sonde ACTIVE (candidats passifs + cibles de contrôle), capturée"
# Copie de la politique avec la sonde ACTIVÉE (l'original reste désactivé).
sed 's/^  actif: false .*/  actif: true                      # activée pour la démonstration M9.1/' \
    policy/mcp_autorises.yml > "$M/politique_demo.yml"
grep -q '^  actif: true' "$M/politique_demo.yml" || { echo "[ARRET] politique" >&2; exit 5; }
docker run -d --rm --name "$SONDE" --network "$RESEAU" --ip 172.20.30.252 \
    -v "$ROOT/analyzer":/a:ro -v "$ROOT/mesures/py-site":/site:ro -v "$M":/sortie \
    -e PYTHONPATH=/site -w /a "$IMG_PY" sleep 600 >/dev/null
docker run -d --rm --init --name capture-actif --network "container:$SONDE" \
    -v "$M/pcap":/p --entrypoint tcpdump "$IMG_CAPTURE" -i eth0 -U -s 0 \
    -w /p/actif.pcap >/dev/null
sleep 3
memoire
docker exec "$SONDE" python sonde_active.py -p /sortie/politique_demo.yml \
    --conn-log /sortie/zeek/passif/conn.log --ssl-log /sortie/zeek/passif/ssl.log \
    --alertes /sortie/alertes_passives.jsonl \
    --cible 172.20.10.41:6499 --cible 172.20.10.99:6400 --cible https://192.0.2.10:443 \
    -o /sortie/resultats_actifs.jsonl -j /sortie/journal_sonde.jsonl

echo "[6/7] Balayage périodique, un cycle, plage 172.20.10.40/29, sans candidat passif"
sed 's|^    - 172.20.10.0/24 .*|    - 172.20.10.40/29              # plage réduite (démonstration)|' \
    "$M/politique_demo.yml" > "$M/politique_balayage.yml"
grep -q '172.20.10.40/29' "$M/politique_balayage.yml" || { echo "[ARRET] politique" >&2; exit 5; }
docker exec "$SONDE" python sonde_active.py -p /sortie/politique_balayage.yml --balayage \
    -o /sortie/resultats_balayage.jsonl -j /sortie/journal_balayage.jsonl \
    | grep -v ' INJOIGNABLE ' || true
echo "    (lignes INJOIGNABLE masquées ; détail dans resultats_balayage.jsonl)"
echo "[6b/7] Même balayage SANS aucun nom connu (section serveurs retirée) : limite attendue"
"$PY" - "$M/politique_balayage.yml" "$M/politique_balayage_sans_noms.yml" <<'EOF2'
import sys, yaml
d = yaml.safe_load(open(sys.argv[1], encoding="utf-8"))
d["serveurs"] = []          # aucun nom DNS déclaré : la sonde n'a que les adresses
yaml.safe_dump(d, open(sys.argv[2], "w", encoding="utf-8"), allow_unicode=True)
EOF2
docker exec "$SONDE" python sonde_active.py -p /sortie/politique_balayage_sans_noms.yml \
    --balayage -o /sortie/resultats_balayage_sans_noms.jsonl \
    -j /sortie/journal_balayage_sans_noms.jsonl | grep -v ' INJOIGNABLE ' || true
sleep 2
docker stop -t 2 capture-actif >/dev/null 2>&1

echo "[7/7] Arrêt, puis contrôles sur la capture de la sonde active"
nettoyer
trap - EXIT
docker run --rm -v "$M/pcap":/p --entrypoint tcpdump "$IMG_CAPTURE" -nr /p/actif.pcap \
    "host 192.0.2.10" 2>/dev/null | wc -l | sed 's/^/    paquets vers 192.0.2.10 (hors plage) : /'
docker run --rm --user "$(id -u):$(id -g)" -v "$ROOT:/data:ro" \
    -v "$M/zeek/actif:/out" -w /out zeek/zeek:9.0.0 \
    zeek -C -r "/data/$SORTIE_REL/pcap/actif.pcap" /data/zeek-mcp-rachidar/scripts \
    LogAscii::use_json=T >/dev/null 2>&1
echo "[FIN] sorties dans $M ; synthèse : python scripts/analyser_sonde_active.py $SORTIE_REL"
