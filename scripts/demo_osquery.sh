#!/usr/bin/env bash
# =============================================================================
# MCP-SENTINEL : démonstration M9.3, inventaire d'un POSTE par osquery.
#
#   1. poste simulé jetable (targets/poste-simule) : une utilisatrice, cinq
#      fichiers de configuration MCP, trois VRAIS serveurs MCP (stdio, HTTP sur
#      toutes les interfaces, HTTP sur la boucle locale), deux leurres ;
#   2. osquery interroge le poste avec le pack (osquery/mcp_sentinel_pack.conf) ;
#   3. analyzer/osquery_parser.py en tire des événements de graphe ;
#   4. ces événements sont versés dans Neo4j (même graphe que les sondes réseau)
#      et relus par une requête Cypher ;
#   5. contrôle de minimisation : le FAUX secret de test ne doit figurer dans
#      aucune sortie de MCP-SENTINEL.
# Usage : bash scripts/demo_osquery.sh   (sortie : mesures/m9.3/)
# =============================================================================
set -u
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT"
M="$ROOT/mesures/m9.3"
POSTE="sentinel-poste-alice"
IMG="mcp-sentinel-poste-simule:m9.3"
PY="$HOME/anaconda3/bin/python"

nettoyer() {
    docker stop -t 2 "$POSTE" >/dev/null 2>&1
    docker run --rm -v "$M":/d alpine:3.20.3 chown -R "$(id -u):$(id -g)" /d >/dev/null 2>&1
}
trap nettoyer EXIT
memoire() {
    local ko; ko=$(awk '/MemAvailable/{print $2}' /proc/meminfo)
    echo "    mémoire disponible : $((ko / 1024)) Mo"
    [ "$ko" -lt 1048576 ] && { echo "[ARRET] memoire < 1 Go" >&2; exit 2; }
}

memoire
rm -rf "$M" && mkdir -p "$M/sortie" && chmod 777 "$M/sortie"

echo "[1/5] Image du poste simulé (osquery officiel 5.17.0 + SDK mcp 2.3.0)"
docker build -q -t "$IMG" targets/poste-simule >/dev/null || { echo "[ARRET] build" >&2; exit 3; }

echo "[2/5] Poste simulé, puis interrogation osquery avec le pack"
# SYS_PTRACE : sans elle, osquery ne peut pas relier un port en écoute au
# processus d'un AUTRE utilisateur (lecture de /proc/<pid>/fd), et la table
# listening_ports reste vide (constaté au premier passage). Un vrai agent
# osquery tourne en root sur l'hôte, avec cette capacité.
docker run -d --rm --name "$POSTE" --hostname poste-alice --network mcp-sentinel-net \
    --cap-add SYS_PTRACE --ip 172.20.10.70 --memory 512m -v "$ROOT/osquery":/pack:ro -v "$M/sortie":/sortie \
    "$IMG" >/dev/null
docker exec "$POSTE" bash /usr/local/bin/preparer_poste.sh
memoire
nettoyer
trap - EXIT

echo "[3/5] Événements de graphe (analyzer/osquery_parser.py)"
"$PY" analyzer/osquery_parser.py "$M/sortie/poste-alice" -g "$M/evenements_poste.jsonl"

echo "[4/5] Neo4j : versement puis relecture"
memoire
docker compose up -d neo4j 2>&1 | grep -i error && { echo "[ARRET] neo4j" >&2; exit 4; }
set -a; . ./.env; set +a          # mot de passe Neo4j, jamais affiché
for _ in $(seq 1 45); do
    docker exec sentinel-neo4j cypher-shell -u neo4j -p "$NEO4J_PASSWORD" "RETURN 1" \
        >/dev/null 2>&1 && break
    sleep 2
done
: > "$M/alertes_vides.jsonl"
NEO4J_URI=bolt://127.0.0.1:7687 "$PY" analyzer/neo4j_peupler.py "$M/alertes_vides.jsonl" \
    "$M/evenements_poste.jsonl" 2>&1 | grep -E 'COUCHE 4|ConfigMCP|MCPServer|Host' | head -12
docker exec sentinel-neo4j cypher-shell -u neo4j -p "$NEO4J_PASSWORD" --format plain \
    "MATCH (h:Host {nom_poste: 'poste-alice'})-[r]->(n) RETURN type(r) AS relation, labels(n)[0] AS noeud, coalesce(n.chemin, toString(n.port)) AS cle, coalesce(n.client, n.transport) AS detail, n.expose_reseau AS expose_reseau ORDER BY relation, cle" \
    | tee "$M/graphe_poste.txt"
memoire
docker compose stop neo4j >/dev/null 2>&1

echo "[5/5] Minimisation : le faux secret de test dans les sorties"
printf '    résultats BRUTS d osquery (sur le poste) : %s fichier(s)\n' \
    "$(grep -l NEPASCOPIER "$M"/sortie/poste-alice/*.json 2>/dev/null | wc -l)"
printf '    événements MCP-SENTINEL : %s occurrence(s)\n' \
    "$(grep -c NEPASCOPIER "$M/evenements_poste.jsonl")"
echo "[FIN] sorties dans $M"
