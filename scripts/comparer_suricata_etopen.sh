#!/usr/bin/env bash
# =============================================================================
# MCP-SENTINEL : comparaison avec un IDS a signatures (M7.2).
#
# Rejoue Suricata 7.0.7 + regles ET Open (figees par empreinte) sur les 4
# captures du corpus, et affiche les alertes. But : montrer honnetement ce
# qu'un IDS a signatures voit (ou non) sur du trafic MCP, face a MCP-SENTINEL.
# Voir docs/COMPARAISON.md.
#
# ET Open est une publication ROULANTE : on ne la versionne pas (licence +
# taille). On la recupere par URL et on VERIFIE son empreinte, comme pour les
# donnees tierces CTU. Si l'empreinte differe (ET Open a change), le script le
# dit : la mesure publiee vaut pour l'instantane indique dans docs/COMPARAISON.md.
#
# Images jetables (--rm). Ne touche a aucun code de detection (gele).
# Usage : bash scripts/comparer_suricata_etopen.sh
# =============================================================================
set -uo pipefail
cd "$(dirname "$0")/.."
ROOT="$PWD"

IMAGE="jasonish/suricata:7.0.7"
URL="https://rules.emergingthreats.net/open/suricata-7.0.7/emerging.rules.tar.gz"
SHA_PUBLIE="d5330ebe76cb36cfad3621f2d9c66d0d5894d55a8778dba1f6c21c99a777b035"
M="mesures/m7.2-comparaison"
mkdir -p "$M/out"

if [ ! -f "$M/et-open.tar.gz" ]; then
    echo "[1/3] Telechargement ET Open (instantane)"
    curl -fsSL -o "$M/et-open.tar.gz" "$URL"
fi
SHA=$(sha256sum "$M/et-open.tar.gz" | awk '{print $1}')
echo "[i] SHA-256 ET Open : $SHA"
[ "$SHA" = "$SHA_PUBLIE" ] && echo "[i] identique a l'instantane publie" \
    || echo "[!] DIFFERENT de l'instantane publie ($SHA_PUBLIE) : ET Open a change depuis la mesure"

echo "[2/3] Extraction et fusion des regles"
rm -rf "$M/etrules" && mkdir -p "$M/etrules"
tar xzf "$M/et-open.tar.gz" -C "$M/etrules"
cat "$M/etrules/rules/"*.rules > "$M/all.rules" 2>/dev/null
echo "[i] $(grep -cE '^(alert|drop|reject)' "$M/all.rules") regles"

echo "[3/3] Suricata sur les 4 captures du corpus"
for cap in heritee-sans-etat heritee-session-pinot moderne-2026-07-28 heritee-inspector-cve-2025-49596; do
    od="$M/out/$cap"; rm -rf "$od"; mkdir -p "$od"
    docker run --rm -v "$ROOT":/data -w /data "$IMAGE" \
        suricata -r "/data/datasets/mcp-sentinel-corpus-v1/captures/$cap.pcap" \
        -S "/data/$M/all.rules" -l "/data/$od" \
        --set vars.address-groups.HOME_NET="[172.20.0.0/16]" \
        --set vars.address-groups.EXTERNAL_NET=any >/dev/null 2>&1
    n=$(grep -c '"event_type":"alert"' "$od/eve.json" 2>/dev/null); n=${n:-0}
    echo "  $cap : $n alerte(s) Suricata"
    grep '"event_type":"alert"' "$od/eve.json" 2>/dev/null \
        | sed -E 's/.*"signature":"([^"]+)".*"signature_id":([0-9]+).*/     -> sid \2 : \1/' | sort -u
done
echo "[OK] voir aussi docs/COMPARAISON.md pour la lecture."
