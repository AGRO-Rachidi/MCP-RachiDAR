#!/usr/bin/env bash
# =============================================================================
# MCP-SENTINEL : M9.7, scénario « parcours OAuth complet » (consigne du
# superviseur : un client officiel qui suit le parcours d'autorisation contre
# un serveur protégé ne doit produire AUCUNE alerte).
#
#   - serveur d'autorisation du labo (scripts/as_labo.py, écrit par nous) ;
#   - serveur MCP officiel PROTÉGÉ (SDK mcp 2.3.0, cible mcp-2026-protege en
#     mode labo : jetons JWT vérifiés, EN CLAIR pour que la sonde passive voie) ;
#   - client officiel (ClientCredentialsOAuthProvider) : sans jeton -> 401 ->
#     métadonnées -> jeton -> requêtes authentifiées -> outils -> un appel.
# Trafic GÉNÉRÉ PAR NOUS, capturé, puis : événements bruts (ancienne
# présentation, score A) et constats (score B), sur la MÊME capture.
# Secrets du labo tirés au hasard à chaque exécution, jamais écrits dans le dépôt.
# Usage : bash scripts/demo_oauth.sh   (sortie : mesures/m9.7/oauth/)
# =============================================================================
set -u
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT"
M="$ROOT/mesures/m9.7/oauth"
RESEAU="mcp-sentinel-net"
IMG_PY="python:3.12.11-slim"
IMG_CAPTURE="mcp-sentinel-capture:4.99.4"
IMG_SRV="mcp-sentinel-lab-target-mcp-2026-protege"
NOM_SRV="sentinel-target-mcp-2026-protege"
AS="sentinel-as-labo"
SRV="sentinel-mcp-oauth"
CLIENT="sentinel-client-oauth"
PY="$HOME/anaconda3/bin/python"
EMETTEUR="http://$AS:9000"

nettoyer() {
    docker stop -t 2 capture-oauth "$CLIENT" "$SRV" "$AS" >/dev/null 2>&1
    docker run --rm -v "$M":/d alpine:3.20.3 chown -R "$(id -u):$(id -g)" /d >/dev/null 2>&1
}
trap nettoyer EXIT
ko=$(awk '/MemAvailable/{print $2}' /proc/meminfo)
echo "    mémoire disponible : $((ko / 1024)) Mo"
[ "$ko" -lt 1048576 ] && { echo "[ARRET] memoire < 1 Go" >&2; exit 2; }
rm -rf "$M" && mkdir -p "$M"/{pcap,zeek} && chmod 777 "$M/pcap" "$M"

SECRET=$("$PY" -c 'import secrets;print(secrets.token_urlsafe(24))')
CLE=$("$PY" -c 'import secrets;print(secrets.token_urlsafe(32))')

echo "[1/5] Image du serveur protégé (mode labo optionnel)"
docker compose build -q target-mcp-2026-protege >/dev/null || exit 3

echo "[2/5] Serveur d'autorisation du labo et serveur MCP protégé (en clair)"
docker run -d --rm --name "$AS" --network "$RESEAU" --ip 172.20.10.44 --memory 64m \
    -e AS_EMETTEUR="$EMETTEUR" -e AS_CLIENT_ID=client-labo -e AS_CLIENT_SECRET="$SECRET" \
    -e AS_CLE_JWT="$CLE" -v "$ROOT/scripts":/s:ro "$IMG_PY" python -u /s/as_labo.py >/dev/null
docker run -d --rm --name "$SRV" --network "$RESEAU" --ip 172.20.10.45 \
    --network-alias "$NOM_SRV" --memory 256m -e LABO_CLE_JWT="$CLE" \
    -e LABO_EMETTEUR="$EMETTEUR" -e LABO_TLS=0 "$IMG_SRV" >/dev/null
for _ in $(seq 1 20); do
    docker run --rm --network "$RESEAU" "$IMG_PY" python -c \
      "import socket;[socket.create_connection((h,p),timeout=2) for h,p in (('$AS',9000),('$NOM_SRV',6402))]" \
      >/dev/null 2>&1 && break
    sleep 2
done

echo "[3/5] Client officiel : parcours OAuth complet (capturé)"
docker run -d --rm --name "$CLIENT" --network "$RESEAU" --ip 172.20.30.245 \
    -v "$ROOT/scripts":/s:ro -v "$ROOT/mesures/py-site":/site:ro -v "$M":/sortie \
    -e PYTHONPATH=/site "$IMG_PY" sleep 120 >/dev/null
docker run -d --rm --init --name capture-oauth --network "container:$CLIENT" \
    -v "$M/pcap":/p --entrypoint tcpdump "$IMG_CAPTURE" -i eth0 -U -s 0 -w /p/oauth.pcap \
    'tcp port 6402 or tcp port 9000' >/dev/null
sleep 3
docker exec "$CLIENT" python /s/client_oauth_labo.py "http://$NOM_SRV:6402/mcp" "$EMETTEUR" \
    client-labo "$SECRET" /sortie/client.json
sleep 2
docker logs "$AS" > "$M/journal_as.jsonl" 2>&1
nettoyer
trap - EXIT

echo "[4/5] Zeek (paquet MCP-SENTINEL) sur la capture"
docker run --rm --user "$(id -u):$(id -g)" -v "$ROOT:/data:ro" -v "$M/zeek:/out" -w /out \
    zeek/zeek:9.0.0 zeek -C -r /data/mesures/m9.7/oauth/pcap/oauth.pcap \
    /data/zeek-mcp-sentinel/scripts LogAscii::use_json=T >/dev/null 2>&1

echo "[5/5] Événements bruts (score A) puis constats (score B), sans puis avec politique"
"$PY" - "$M" <<'EOF'
import io, json, os, sys, contextlib, collections
sys.path.insert(0, "analyzer")
import mcp_fingerprint as m, zeek_parser as z, constats as k
from politique import Politique
d = sys.argv[1]
import yaml
pol = Politique.charger("policy/mcp_autorises.yml")
# Cas RÉALISTE : l'organisation DÉCLARE son serveur protégé (dans la politique
# du dépôt, il joue exprès le serveur fantôme de M9.1, et son nom court sans
# point déclenche le faux positif connu L08 de REBINDING_DNS).
donnees = yaml.safe_load(open("policy/mcp_autorises.yml", encoding="utf-8"))
donnees["serveurs"].append({"nom": "capteurs-proteges", "port": 6402,
                            "noms_dns": ["sentinel-target-mcp-2026-protege"],
                            "outils_autorises": ["lire_capteur"]})
declare = Politique(donnees)
for nom, p in (("sans politique", None), ("avec politique", pol),
               ("serveur declare", declare)):
    with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
        pc = m.analyser_pcap(f"{d}/pcap/oauth.pcap", politique=p)["alertes"]
        zk = z.analyser_zeek_http(f"{d}/zeek/http.log", politique=p)["alertes"]
    for sonde, ev in (("PCAP", pc), ("Zeek", zk)):
        c = k.construire(ev)
        vus = [x for x in c if x["categorie"] != "inventaire"]
        print(f"{sonde:4} {nom:15} A (alertes brutes) : {len(ev)} "
              f"{dict(collections.Counter((e['type'], e['resultat']) for e in ev))}")
        print(f"{'':4} {'':15} B (constats/alertes client) : {len(vus)} "
              f"{[(x['probleme'], x['severite']) for x in vus]} ; inventaire "
              f"{[x['probleme'] for x in c if x['categorie'] == 'inventaire']}")
        json.dump({"evenements": ev, "constats": c},
                  open(f"{d}/resultat_{sonde}_{nom.replace(' ', '_')}.json", "w"),
                  ensure_ascii=False, indent=1, default=str)
EOF
echo "--- client :"; cat "$M/client.json"; echo
echo "--- serveur d'autorisation :"; cat "$M/journal_as.jsonl"
echo "--- séquence HTTP vue par Zeek :"
"$PY" -c "
import json
for l in open('$M/zeek/http.log'):
    e=json.loads(l); print(e.get('method'), e.get('host'), e.get('uri'), e.get('status_code'), 'auth' if e.get('auth_present') else '-')"
echo "[FIN] sorties dans $M"
