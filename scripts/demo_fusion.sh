#!/usr/bin/env bash
# =============================================================================
# MCP-SENTINEL : démonstration M9.5, UN serveur vu par TROIS sources.
#
# Sur le poste simulé (targets/poste-simule), le serveur notes-mcp écoute sur
# 0.0.0.0:8765. Il est observé en même temps par :
#   - l'agent du poste (osquery, pack MCP-SENTINEL) ;
#   - la sonde PASSIVE (Zeek + paquet), pendant qu'un client l'utilise
#     (trafic GÉNÉRÉ PAR NOUS : tools/list sans authentification) ;
#   - la sonde ACTIVE (politique de démonstration, plage du labo).
# analyzer/fusion.py doit en faire UN serveur, corroboré, puis Neo4j le relit.
# Usage : bash scripts/demo_fusion.sh   (sortie : mesures/m9.5/fusion/)
# =============================================================================
set -u
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT"
M="$ROOT/mesures/m9.5/fusion"
RESEAU="mcp-sentinel-net"
IMG_PY="python:3.12.11-slim"
IMG_CAPTURE="mcp-sentinel-capture:4.99.4"
POSTE="sentinel-poste-alice"
IMG_POSTE="mcp-sentinel-poste-simule:m9.3"
CLIENT="sentinel-client-m95"
SONDE="sentinel-sonde-active"
PY="$HOME/anaconda3/bin/python"

nettoyer() {
    docker stop -t 2 capture-m95 "$CLIENT" "$SONDE" "$POSTE" >/dev/null 2>&1
    docker run --rm -v "$M":/d alpine:3.20.3 chown -R "$(id -u):$(id -g)" /d >/dev/null 2>&1
}
trap nettoyer EXIT
ko=$(awk '/MemAvailable/{print $2}' /proc/meminfo)
echo "    mémoire disponible : $((ko / 1024)) Mo"
[ "$ko" -lt 1048576 ] && { echo "[ARRET] memoire < 1 Go" >&2; exit 2; }
rm -rf "$M" && mkdir -p "$M"/{sortie,pcap,zeek} && chmod 777 "$M/sortie" "$M/pcap"

echo "[1/5] Poste simulé (serveurs MCP réels) et inventaire osquery"
docker build -q -t "$IMG_POSTE" targets/poste-simule >/dev/null || exit 3
docker run -d --rm --name "$POSTE" --hostname poste-alice --network "$RESEAU" \
    --cap-add SYS_PTRACE --ip 172.20.10.70 --memory 512m -v "$ROOT/osquery":/pack:ro \
    -v "$M/sortie":/sortie "$IMG_POSTE" >/dev/null
docker exec "$POSTE" bash /usr/local/bin/preparer_poste.sh

echo "[2/5] Client (généré par nous) qui utilise notes-mcp, capturé (sonde passive)"
docker run -d --rm --name "$CLIENT" --network "$RESEAU" --ip 172.20.30.250 \
    "$IMG_PY" sleep 120 >/dev/null
docker run -d --rm --init --name capture-m95 --network "container:$CLIENT" \
    -v "$M/pcap":/p --entrypoint tcpdump "$IMG_CAPTURE" -i eth0 -U -s 0 \
    -w /p/client.pcap "tcp port 8765" >/dev/null
sleep 3
# Le serveur n'accepte que le Host « localhost » (protection anti-rebinding du
# SDK) : un client du réseau qui l'annonce est accepté, ce qui est justement
# le risque d'un serveur de poste exposé sur toutes les interfaces.
docker exec -i "$CLIENT" python - <<'EOF'
import http.client, json
meta = {"io.modelcontextprotocol/protocolVersion": "2026-07-28",
        "io.modelcontextprotocol/clientInfo": {"name": "demo-m95", "version": "1"},
        "io.modelcontextprotocol/clientCapabilities": {}}
for _ in range(3):
    c = http.client.HTTPConnection("172.20.10.70", 8765, timeout=5)
    c.request("POST", "/mcp", json.dumps({"jsonrpc": "2.0", "id": 1, "method": "tools/list",
                                          "params": {"_meta": meta}}),
              {"Host": "localhost:8765", "Content-Type": "application/json",
               "Accept": "application/json, text/event-stream", "Mcp-Method": "tools/list",
               "MCP-Protocol-Version": "2026-07-28"})
    r = c.getresponse(); r.read(); print("tools/list ->", r.status); c.close()
EOF
sleep 2
docker stop -t 2 capture-m95 >/dev/null 2>&1

echo "[3/5] Sonde active sur le poste (politique de démonstration)"
sed 's/^  actif: false .*/  actif: true                      # activée pour la démonstration M9.5/' \
    policy/mcp_autorises.yml > "$M/politique_demo.yml"
docker run --rm --name "$SONDE" --network "$RESEAU" --ip 172.20.30.252 \
    -v "$ROOT/analyzer":/a:ro -v "$ROOT/mesures/py-site":/site:ro -v "$M":/sortie \
    -e PYTHONPATH=/site -w /a "$IMG_PY" python sonde_active.py -p /sortie/politique_demo.yml \
    --cible 172.20.10.70:8765 -o /sortie/resultats_actifs.jsonl -j /sortie/journal_sonde.jsonl
nettoyer
trap - EXIT

echo "[4/5] Sondes passives et poste, puis FUSION"
docker run --rm --user "$(id -u):$(id -g)" -v "$ROOT:/data:ro" -v "$M/zeek:/out" -w /out \
    zeek/zeek:9.0.0 zeek -C -r /data/mesures/m9.5/fusion/pcap/client.pcap \
    /data/zeek-mcp-sentinel/scripts LogAscii::use_json=T >/dev/null 2>&1
"$PY" analyzer/zeek_parser.py "$M/zeek/http.log" -p policy/mcp_autorises.yml \
    -l "$M/alertes_passives.jsonl" >/dev/null 2>&1
"$PY" analyzer/osquery_parser.py "$M/sortie/poste-alice" -g "$M/evenements_poste.jsonl" >/dev/null
"$PY" analyzer/fusion.py --passif "$M/alertes_passives.jsonl" --actif "$M/resultats_actifs.jsonl" \
    --poste "$M/evenements_poste.jsonl" -g "$M/fusion.jsonl"

echo "[5/5] Neo4j : versement de la fusion et relecture"
docker compose up -d neo4j 2>&1 | grep -i error && exit 4
set -a; . ./.env; set +a          # mot de passe Neo4j, jamais affiché
for _ in $(seq 1 45); do
    docker exec sentinel-neo4j cypher-shell -u neo4j -p "$NEO4J_PASSWORD" "RETURN 1" \
        >/dev/null 2>&1 && break
    sleep 2
done
: > "$M/alertes_vides.jsonl"
NEO4J_URI=bolt://127.0.0.1:7687 "$PY" analyzer/neo4j_peupler.py "$M/alertes_vides.jsonl" \
    "$M/fusion.jsonl" >/dev/null 2>&1
docker exec sentinel-neo4j cypher-shell -u neo4j -p "$NEO4J_PASSWORD" --format plain \
    "MATCH (s:MCPServer {ip: '172.20.10.70', port: 8765}) RETURN s.sources AS sources, s.confiance AS confiance, s.corrobore AS corrobore, s.exposition AS exposition, s.authentification_fusion AS authentification" \
    | tee "$M/graphe_fusion.txt"
docker compose stop neo4j >/dev/null 2>&1
echo "[FIN] sorties dans $M"
