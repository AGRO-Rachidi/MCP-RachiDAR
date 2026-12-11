#!/usr/bin/env bash
# =============================================================================
# MCP-RachiDAR, 9B.3 : validation des règles Wazuh avec le SEUL manager et
# wazuh-logtest (consigne : sans indexeur ; arrêt si la mémoire ne le permet pas).
#
# 1. Événements RÉELS : transitions calculées sur les vrais constats de la
#    démonstration corrigée de M9.7 (mesures/m9.7/demo30b) : première moitié des
#    événements bruts (créations), puis tous (hausses), puis une heure fixée deux
#    jours plus tard (clôtures par inactivité).
# 2. Manager JETABLE (image figée wazuh/wazuh-manager:4.14.0, déjà présente ;
#    nom propre, le conteneur Wazuh existant de la machine n'est PAS touché),
#    règles rules/wazuh/mcp_rachidar_rules.xml montées en lecture seule.
# 3. Chaque événement passe dans wazuh-logtest ; on relève règle et niveau.
# Usage : bash scripts/valider_wazuh.sh   (sortie : mesures/9b3/wazuh/)
# =============================================================================
set -u
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT"
M="${SORTIE_WAZUH:-$ROOT/mesures/9b3/wazuh}"
IMG="wazuh/wazuh-manager:4.14.0"
NOM="mcp-sentinel-wazuh-essai"
PY="$HOME/anaconda3/bin/python"

nettoyer() { docker rm -f "$NOM" >/dev/null 2>&1; }
trap nettoyer EXIT
rm -rf "$M" && mkdir -p "$M"

echo "[1/4] Événements de constats réels (création, hausse, clôture)"
"$PY" - "$M" <<'EOF'
import json, sys
sys.path.insert(0, "analyzer")
import constats as k, transitions_constats as t
d = sys.argv[1]
# Événements bruts réels : démonstration corrigée de M9.7 et serveur tiers s20 de
# M9.6 (initialize puis tools/list : sévérité qui MONTE au fil des passages).
import io, contextlib
import mcp_fingerprint as m
ev = [json.loads(l) for l in open("mesures/m9.7/demo30b/demo-alertes.jsonl") if l.strip()]
with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
    ev += [e for e in m.analyser_pcap("mesures/m9.6-B/s20/pcap/trafic.pcap")["alertes"]
           if e.get("client_ip") != "172.31.96.252"]
ev.sort(key=lambda e: str(e.get("timestamp")))
# Un passage APRÈS CHAQUE événement (le pipeline peut tourner à tout moment ;
# une hausse réelle, initialize puis tools/list, devient visible), puis un
# passage deux jours plus tard (clôtures par inactivité).
tous, etat = [], {}
for i in range(1, len(ev) + 1):
    part = ev[:i]
    e, etat = t.transitions(k.construire(part), etat, str(part[-1].get("timestamp")))
    tous += e
e, etat = t.transitions(k.construire(ev), etat, "2026-11-14T23:59:00+00:00")
tous += e
e1 = tous
with open(f"{d}/evenements.log", "w") as f:
    for e in e1:
        f.write(json.dumps(e, ensure_ascii=False) + "\n")
from collections import Counter
print("    transitions :", dict(Counter(x["transition"] for x in e1)))
EOF

echo "[2/4] Mémoire puis manager Wazuh jetable (sans indexeur)"
ko=$(awk '/MemAvailable/{print $2}' /proc/meminfo)
echo "    mémoire disponible avant : $((ko / 1024)) Mo"
[ "$ko" -lt 2097152 ] && { echo "[ARRET] moins de 2 Go disponibles : le manager n'est pas lancé" >&2; exit 2; }
docker run -d --name "$NOM" --memory 1500m --network none \
    -v "$ROOT/rules/wazuh/mcp_rachidar_rules.xml":/var/ossec/etc/rules/mcp_rachidar_rules.xml:ro \
    "$IMG" >/dev/null
# Prêt = l'analyseur RÉPOND (le socket apparaît avant qu'il ne réponde : défaut
# du premier passage de ce banc, où wazuh-logtest restait muet).
for _ in $(seq 1 60); do
    head -1 "$M/evenements.log" | docker exec -i "$NOM" /var/ossec/bin/wazuh-logtest 2>&1 \
        | grep -q "Phase 3" && break
    sleep 3
done
docker stats --no-stream --format '    mémoire du manager : {{.MemUsage}}' "$NOM"
ko=$(awk '/MemAvailable/{print $2}' /proc/meminfo)
echo "    mémoire disponible pendant : $((ko / 1024)) Mo"
[ "$ko" -lt 1048576 ] && { echo "[ARRET] mémoire < 1 Go" >&2; exit 2; }

echo "[3/4] wazuh-logtest : UNE session pour tous les événements"
# Une session par ligne se fermait avant la réponse de l'analyseur (seule la
# dernière réponse était écrite : défaut du deuxième passage de ce banc). On
# garde l'entrée ouverte quelques secondes après la dernière ligne.
( cat "$M/evenements.log"; sleep 8 ) | docker exec -i "$NOM" /var/ossec/bin/wazuh-logtest \
    > "$M/logtest.txt" 2>&1
docker exec "$NOM" /var/ossec/bin/wazuh-logtest -V 2>&1 | head -1 > "$M/version.txt" || true
nettoyer
trap - EXIT

echo "[4/4] Règle déclenchée par événement"
"$PY" - "$M" <<'EOF'
import json, re, sys
d = sys.argv[1]
evts = [json.loads(l) for l in open(f"{d}/evenements.log")]
blocs = open(f"{d}/logtest.txt").read().split("**Phase 1:")[1:]
print(f"    {len(evts)} événement(s) envoyé(s), {len(blocs)} réponse(s) de wazuh-logtest")
for e, b in zip(evts, blocs):
    p3 = b.split("Phase 3", 1)[1] if "Phase 3" in b else ""
    rid = re.search(r"id: '(\d+)'", p3)
    niv = re.search(r"level: '(\d+)'", p3)
    print(f"    {e['transition']:9} {e['severite']:8} {e['probleme']:24} -> règle "
          f"{rid.group(1) if rid else 'AUCUNE'} niveau {niv.group(1) if niv else '-'}")
EOF
echo "[FIN] sorties dans $M"
