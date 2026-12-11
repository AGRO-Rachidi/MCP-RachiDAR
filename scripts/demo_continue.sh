#!/usr/bin/env bash
# =============================================================================
# MCP-RachiDAR : démonstration EN CONTINU, en direct (M6.5).
#
# But : prouver que la chaîne fonctionne EN DIRECT (pas sur un PCAP figé) et
# SANS intervention. Zeek écoute l'interface du réseau mcp-sentinel-net ; un
# générateur alterne trafic normal, attaques et serveurs ÉPHÉMÈRES (qui
# apparaissent puis disparaissent) ; une boucle lit les journaux Zeek, en tire
# les alertes, peuple Neo4j ; le dashboard reflète tout cela. On mesure le
# délai entre une requête et l'apparition de son alerte, et on photographie le
# dashboard (HTML + API) dans docs/demo/.
#
# Garde-fous : deux cibles du labo au plus à la fois ; arrêt si la mémoire
# disponible passe sous 1 Go. Tout reste local.
#
# Usage : bash scripts/demo_continue.sh [duree_secondes]   (défaut 1800 = 30 min)
# =============================================================================
set -uo pipefail
cd "$(dirname "$0")/.."

DUREE="${1:-1800}"
PY="$HOME/anaconda3/bin/python"
POL="policy/mcp_autorises.yml"
# Décision 4 : la fenêtre glissante (9B.2) se lit dans la politique.
FENETRE_GLISSANTE="${FENETRE_GLISSANTE:-$("$PY" -c "import sys; sys.path.insert(0, 'analyzer'); from politique import Politique; print(Politique.charger('$POL').fenetre_glissante)")}"
export FENETRE_GLISSANTE
RESEAU="mcp-sentinel-net"
IMG_CLIENT="curlimages/curl:8.10.1"
# Dossier de sortie : docs/demo par défaut (preuves de M6.5) ; DEMO=... pour
# une autre mesure (M9.7 : mesures/m9.7/demo30) sans écraser les preuves publiées.
DEMO="${DEMO:-docs/demo}"; mkdir -p "$DEMO" logs
LOGS_ZEEK="$(mktemp -d)"
# M10.3 : Zeek tourne en root SANS capacités, donc sans le droit d'écrire dans le
# dossier d'un autre ; il reçoit notre GROUPE (--user 0:gid) et le dossier lui est
# ouvert en 770 (notre groupe personnel : personne d'autre).
chmod 770 "$LOGS_ZEEK"
ALERTES="logs/demo-alertes.jsonl"; GRAPHE="logs/demo-graphe.jsonl"
: > "$ALERTES"; : > "$GRAPHE"; : > "$DEMO/latences.csv"
echo "scenario,t_envoi,t_detection,latence_s" > "$DEMO/latences.csv"
[ -f .env ] && { set -a; . ./.env; set +a; }
# M10.3 : plus de mot de passe de repli connu de tous ; on s'arrête net s'il manque.
: "${NEO4J_PASSWORD:?NEO4J_PASSWORD manquant : le définir dans .env (voir .env.example)}"
BR="br-$(docker network inspect "$RESEAU" -f '{{.Id}}' 2>/dev/null | cut -c1-12)"

PIDS=()
terminer() {
    echo "[demo] arrêt et nettoyage..."
    for p in "${PIDS[@]:-}"; do kill "$p" 2>/dev/null || true; done
    [ -n "${DASH:-}" ] && kill "$DASH" 2>/dev/null || true
    docker stop -t 3 demo-zeek >/dev/null 2>&1 || true
    docker compose stop target-mcp-2026 target-dnsrebind-vuln target-mcp-2026-nonconforme target-pinot-vuln fake-pinot >/dev/null 2>&1 || true
    rm -rf "$LOGS_ZEEK"
    echo "[demo] Neo4j laissé tourné pour consultation du dashboard ; l'arrêter avec : docker compose stop neo4j"
}
trap terminer EXIT
mem_ok() { [ "$(awk '/MemAvailable/{print $2}' /proc/meminfo)" -ge 1048576 ]; }

echo "[demo] 1. Neo4j"
docker compose up -d neo4j >/dev/null 2>&1
for _ in $(seq 1 60); do
    docker exec sentinel-neo4j cypher-shell -u neo4j -p "$NEO4J_PASSWORD" "RETURN 1" >/dev/null 2>&1 && break
    sleep 2
done

echo "[demo] 2. Zeek EN DIRECT sur $BR"
# M10.3 : Zeek reste root (essai : un compte ordinaire se voit refuser la capture,
# « pcap_error: socket: Operation not permitted »), mais root SANS pouvoirs : toutes
# les capacités retirées sauf les deux de la capture, aucune élévation possible,
# disque en lecture seule (seul /out, ses journaux, est inscriptible), mémoire et
# nombre de processus plafonnés. Image figée par empreinte (M10.5). Vérifié en M10.3 (capture, journaux écrits dans
# le dossier de l'hôte via le groupe).
docker run -d --rm --name demo-zeek --net=host --user "0:$(id -g)" \
    --cap-drop ALL --cap-add=NET_RAW --cap-add=NET_ADMIN \
    --security-opt no-new-privileges:true --read-only --tmpfs /tmp:size=64m \
    --memory 1g --pids-limit 128 \
    -v "$PWD/zeek-mcp-rachidar:/data/zeek-mcp-rachidar:ro" -v "$LOGS_ZEEK:/out" -w /out \
    zeek/zeek:9.0.0@sha256:70733f4e540ba1608e37e00c6a93d009f79734262c9ec2ba09d90aa9abc16de5 \
    zeek -C -i "$BR" /data/zeek-mcp-rachidar/scripts LogAscii::use_json=T >/dev/null 2>&1

echo "[demo] 3. Dashboard (Flask) en fond"
# M10.2 : le tableau de bord exige une session. Compte LECTEUR jetable (mot de
# passe tiré au hasard, seulement haché, dans le dossier temporaire de la démo),
# connexion comme un analyste (jeton CSRF puis cookie), instantanés avec la session.
export MCP_RACHIDAR_COMPTES="$LOGS_ZEEK/comptes.json"
MDP_DEMO=$("$PY" -c 'import secrets;print(secrets.token_urlsafe(18))')
"$PY" -c "import sys; sys.path.insert(0, 'dashboard'); import securite as s; s.Comptes('$MCP_RACHIDAR_COMPTES').ajouter('demo', '$MDP_DEMO', 'lecteur')"
NEO4J_PASSWORD="$NEO4J_PASSWORD" \
    LOG_ALERTES_PATH="$ALERTES" "$PY" dashboard/app.py >logs/demo-dashboard.log 2>&1 &
DASH=$!
for _ in $(seq 1 30); do curl -s -o /dev/null -m 2 http://localhost:5000/connexion 2>/dev/null && break; sleep 1; done
COOKIES="$LOGS_ZEEK/cookies.txt"
JETON=$(curl -s -c "$COOKIES" http://localhost:5000/connexion | sed -n 's/.*name="jeton_csrf" value="\([^"]*\)".*/\1/p')
curl -s -b "$COOKIES" -c "$COOKIES" -o /dev/null --data-urlencode "jeton_csrf=$JETON" \
    --data-urlencode "nom=demo" --data-urlencode "mot_de_passe=$MDP_DEMO" http://localhost:5000/connexion

FIN=$(( $(date +%s) + DUREE ))

# --- Boucle pipeline INCRÉMENTALE : on ne lit que les NOUVELLES lignes du
# http.log depuis la dernière fois (M6.7.1), au lieu de ré-analyser tout le
# journal cumulatif à chaque cycle : coût par cycle constant, latence bornée.
# Le traitement d'un fragment est dans scripts/lib_demo_pipeline.sh (testé) ;
# correctif M9.7 : chaque événement n'entre qu'UNE fois dans le journal.
. scripts/lib_demo_pipeline.sh   # chemin relatif : le script s'est placé à la racine du dépôt
(
  while [ "$(date +%s)" -lt "$FIN" ]; do
    traiter_fragment
    sleep 5
  done
) & PIPELINE=$!; PIDS+=($PIPELINE)

# --- Instantanés du dashboard (HTML + API) toutes les 60 s ---
(
  i=0
  while [ "$(date +%s)" -lt "$FIN" ]; do
    curl -s -m 5 -b "$COOKIES" http://localhost:5000/            > "$DEMO/dashboard-$(printf '%02d' $i).html" 2>/dev/null || true
    curl -s -m 5 -b "$COOKIES" http://localhost:5000/api/health  > "$DEMO/health-$(printf '%02d' $i).json" 2>/dev/null || true
    i=$((i+1)); sleep 300
  done
) & PIDS+=($!)

# --- Sonde de LATENCE : attaque rebinding marquée, délai jusqu'à l'alerte ---
sonde_latence() {
    local hote="evil-$(date +%s).attacker.example"
    local t0; t0=$(date +%s.%N)
    docker run --rm --network "$RESEAU" "$IMG_CLIENT" -s -o /dev/null -m 6 \
        -X POST "http://sentinel-target-dnsrebind-vuln:6300/mcp" \
        -H "Content-Type: application/json" -H "Accept: application/json, text/event-stream" \
        -H "Host: $hote:6300" -H "Origin: https://$hote" \
        -H "Authorization: Bearer jeton-labo" -H "MCP-Protocol-Version: 2025-06-18" \
        -d '{"jsonrpc":"2.0","id":9,"method":"tools/call","params":{"name":"echo","arguments":{"message":"x"}}}' 2>/dev/null || true
    # On attend l'alerte portant CET hôte usurpé précis (unique par sonde),
    # pour mesurer la latence de CETTE requête (pas d'une attaque antérieure).
    # Fenêtre large : la latence inclut le tampon de journalisation de Zeek en
    # direct plus la période de la boucle pipeline ; c'est la latence RÉELLE de
    # bout en bout de cette architecture, on la mesure telle quelle.
    for _ in $(seq 1 240); do
        if grep -q "$hote" "$ALERTES" 2>/dev/null; then
            local t1; t1=$(date +%s.%N)
            awk -v s="rebinding" -v a="$t0" -v b="$t1" 'BEGIN{printf "%s,%.2f,%.2f,%.2f\n",s,a,b,b-a}' >> "$DEMO/latences.csv"
            return
        fi
        sleep 0.5
    done
}

# --- Générateur de trafic : normal + attaques + serveur éphémère ---
echo "[demo] 4. Générateur de trafic (durée ${DUREE}s)"
docker compose up -d target-dnsrebind-vuln >/dev/null 2>&1   # cible stable
META='"_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28","io.modelcontextprotocol/clientInfo":{"name":"demo","version":"1"},"io.modelcontextprotocol/clientCapabilities":{}}'
cli() { docker run --rm --network "$RESEAU" "$IMG_CLIENT" -s -o /dev/null -m 6 "$@" 2>/dev/null || true; }
cycle=0
while [ "$(date +%s)" -lt "$FIN" ]; do
    mem_ok || { echo "[demo][ARRÊT] mémoire < 1 Go"; break; }
    cycle=$((cycle+1))
    # Normal : echo authentifié sur dnsrebind-vuln (Host cohérent).
    cli -X POST "http://sentinel-target-dnsrebind-vuln:6300/mcp" -H "Content-Type: application/json" \
        -H "Accept: application/json, text/event-stream" -H "Host: localhost:6300" \
        -H "Authorization: Bearer ok" -H "MCP-Protocol-Version: 2025-06-18" \
        -d '{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"echo","arguments":{"message":"salut"}}}'
    # Attaque rebinding (Host usurpé) + mesure de latence, EN FOND pour ne pas
    # bloquer le générateur. Lancée périodiquement (quelques échantillons).
    if [ $(( cycle % 4 )) -eq 1 ]; then sonde_latence & PIDS+=($!); fi
    # Serveur ÉPHÉMÈRE : un cycle sur trois, on fait apparaître mcp-2026
    # nonconforme (désync), on l'exerce, puis on le fait disparaître.
    if [ $((cycle % 3)) -eq 0 ]; then
        docker compose up -d target-mcp-2026-nonconforme >/dev/null 2>&1
        for _ in $(seq 1 20); do cli -o /dev/null "http://sentinel-target-mcp-2026-nonconforme:6401/" && break; sleep 1; done
        # Désynchronisation du corpus (M05 + M06) : en-têtes « tools/list, echo »,
        # corps « tools/call lire_capteur ». Correctif M9.7 : le corps appelait
        # « echo », outil INCONNU de cette cible ; elle répondait 404 et la
        # requête contradictoire n'était jamais acceptée (scénario inopérant
        # depuis M6.5 ; les sondes la classaient, à juste titre, refusée).
        cli -X POST "http://sentinel-target-mcp-2026-nonconforme:6401/mcp" -H "Content-Type: application/json" \
            -H "Accept: application/json, text/event-stream" -H "Host: localhost:6401" \
            -H "MCP-Protocol-Version: 2026-07-28" -H "Mcp-Method: tools/list" -H "Mcp-Name: echo" \
            -d '{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"lire_capteur","arguments":{"identifiant":"T1"},'"$META"'}}'
        sleep 5
        docker compose stop target-mcp-2026-nonconforme >/dev/null 2>&1   # il DISPARAÎT
    fi
    sleep 10
done

echo "[demo] fin de la fenêtre ; dernier passage pipeline + instantané"
# On laisse la boucle finir son cycle, puis on traite SEULEMENT les lignes
# arrivées depuis (avant M9.7 : réanalyse de tout le journal, ajoutée une
# seconde fois au journal cumulatif).
wait "$PIPELINE" 2>/dev/null || true
traiter_fragment
curl -s -m 5 -b "$COOKIES" http://localhost:5000/ > "$DEMO/dashboard-final.html" 2>/dev/null || true
echo "[demo] alertes totales : $(grep -c . "$ALERTES" 2>/dev/null || echo 0)"
echo "[demo] latences : $DEMO/latences.csv"
cat "$DEMO/latences.csv"
