#!/usr/bin/env bash
# =============================================================================
# MCP-SENTINEL : banc de la couverture des configurations MCP DE PROJET par
# l'inventaire osquery (demande du superviseur du 2026-12-03, point 5).
#
# Pourquoi : un .mcp.json (ou .cursor/mcp.json, .vscode/mcp.json) posé dans un
# projet déclare des serveurs MCP aussi sûrement qu'une configuration globale ;
# arXiv:2611.12377 dit ne pas les lire. On MESURE ce que voit notre requête.
#
# Méthode : conteneur osquery officiel JETABLE (sans réseau). Une utilisatrice,
# 9 configurations de projet à des profondeurs et endroits réalistes, 1 témoin
# global, 1 leurre (« mcp.json.bak », ne doit PAS sortir), et 20 000 fichiers
# ordinaires pour mesurer le COÛT de la requête (osquery parcourt le disque).
# La requête testée est LUE dans le pack (osquery/mcp_sentinel_pack.conf, clé
# mcp_configs_linux) d'un arbre donné : la même procédure sert au score A
# (pack d'avant) et au score B (pack corrigé).
# Usage : bash scripts/banc_osquery_projets.sh <fichier_pack> <sortie.json>
# =============================================================================
set -u
PACK="${1:?pack osquery}"; SORTIE="${2:?fichier de sortie}"
IMG="osquery/osquery:5.17.0-ubuntu24.04"
PY="${PY:-$HOME/anaconda3/bin/python}"
REQUETE=$("$PY" -c "import json,sys;print(json.load(open(sys.argv[1]))['queries']['mcp_configs_linux']['query'])" "$PACK")

# Fichiers ATTENDUS (doivent être trouvés) : chemin -> description.
ATTENDUS="/home/alice/.cursor/mcp.json|témoin global
/home/alice/meteo/.mcp.json|projet, profondeur 1
/home/alice/meteo/.cursor/mcp.json|projet Cursor, profondeur 1
/home/alice/dev/api/.mcp.json|projet, profondeur 2
/home/alice/dev/clients/acme/.mcp.json|projet, profondeur 3
/home/alice/dev/clients/acme/.vscode/mcp.json|projet VS Code, profondeur 3
/home/alice/travail/2026/equipe/outil/.mcp.json|projet, profondeur 4
/home/alice/.local/share/projets/agent/.mcp.json|projet dans un dossier caché, profondeur 4
/srv/agent-interne/.mcp.json|serveur applicatif, hors du dossier personnel
/opt/projets/assistant/.cursor/mcp.json|hors du dossier personnel"
LEURRE="/home/alice/notes/mcp.json.bak"

docker run --rm -i --network none --memory 512m --entrypoint bash "$IMG" -s <<EOF > "$SORTIE.brut" 2>/dev/null
set -e
useradd -m alice >/dev/null 2>&1
while IFS='|' read -r chemin _; do
  mkdir -p "\$(dirname "\$chemin")"; echo '{"mcpServers":{"x":{"command":"npx","args":["meteo-mcp"]}}}' > "\$chemin"
done <<'LISTE'
$ATTENDUS
LISTE
mkdir -p "\$(dirname $LEURRE)"; echo '{}' > $LEURRE
# 20 000 fichiers ordinaires répartis sur 4 niveaux (coût de la requête).
for a in \$(seq 1 20); do for b in \$(seq 1 10); do d=/home/alice/code/r\$a/s\$b/src/lib; mkdir -p \$d
  for c in \$(seq 1 100); do : > \$d/f\$c.js; done; done; done
chown -R alice:alice /home/alice
debut=\$(date +%s%N)
osqueryi --json "$REQUETE"
fin=\$(date +%s%N)
echo "DUREE_MS=\$(( (fin - debut) / 1000000 ))"
EOF

"$PY" - "$SORTIE.brut" "$SORTIE" "$LEURRE" <<PYEOF
import json, re, sys
brut = open(sys.argv[1], encoding="utf-8").read()
duree = int(re.search(r"DUREE_MS=(\d+)", brut).group(1))
lignes = json.loads(brut[:brut.rindex("DUREE_MS=")])
vus = {l["path"] for l in lignes}
attendus = [l.split("|") for l in """$ATTENDUS""".splitlines()]
res = [{"chemin": c, "description": d, "trouve": c in vus} for c, d in attendus]
sortie = {"requete": "mcp_configs_linux", "trouves": sum(r["trouve"] for r in res), "attendus": len(res),
          "leurre_sorti": sys.argv[3] in vus, "duree_requete_ms": duree, "detail": res}
json.dump(sortie, open(sys.argv[2], "w", encoding="utf-8"), ensure_ascii=False, indent=1)
for r in res:
    print(f"  [{'VU ' if r['trouve'] else 'RATÉ'}] {r['chemin']}  ({r['description']})")
print(f"  trouvés {sortie['trouves']}/{sortie['attendus']} ; leurre sorti : {sortie['leurre_sorti']} ; "
      f"durée de la requête : {duree} ms")
PYEOF
