#!/usr/bin/env bash
# =============================================================================
# MCP-SENTINEL, 9B.1 : instantané DATÉ de la base de vulnérabilités OSV pour
# les écosystèmes des serveurs MCP (npm et PyPI).
#
# Pourquoi : comparer le nom et la version ANNONCÉS par un serveur à une base
# publique de vulnérabilités (consigne du superviseur, décisions 1 et 4).
# Source : exports officiels d'OSV (Open Source Vulnerabilities, Google),
#   https://osv-vulnerabilities.storage.googleapis.com/<écosystème>/all.zip
# Les archives restent dans donnees_tierces/ (ignoré par Git) ; seuls ce
# script, les empreintes, les dates et l'extrait réduit utile sont versionnés.
# Licence des données : vérifiée à la source avant tout usage (voir
# docs/VERSIONS_VULNERABLES.md).
#
# Reprenable (curl -C -), un seul téléchargement à la fois (verrou flock : deux
# téléchargements parallèles ont déjà corrompu un fichier dans ce projet),
# taille attendue vérifiée (Content-Length relevé avant le téléchargement).
# Usage : bash scripts/telecharger_osv.sh
# =============================================================================
set -u
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
D="$ROOT/donnees_tierces/osv"
BASE="https://osv-vulnerabilities.storage.googleapis.com"
mkdir -p "$D"
exec 9>"$D/.verrou"
flock -n 9 || { echo "[ARRET] un téléchargement OSV tourne déjà" >&2; exit 2; }

for eco in npm PyPI; do
    url="$BASE/$eco/all.zip"
    entetes=$(curl -sI -m 30 "$url" | tr -d '\r')
    taille=$(echo "$entetes" | awk 'tolower($1)=="content-length:"{print $2}')
    publie=$(echo "$entetes" | awk -F': ' 'tolower($1)=="last-modified"{print $2}')
    f="$D/$eco-all.zip"
    echo "[$eco] attendu : $taille octets, publié le $publie"
    for essai in $(seq 1 30); do
        actuel=$(stat -c %s "$f" 2>/dev/null || echo 0)
        [ "$actuel" = "$taille" ] && break
        curl -s -S -C - -m 1800 -o "$f" "$url" || echo "[$eco] interrompu (essai $essai), reprise"
    done
    actuel=$(stat -c %s "$f" 2>/dev/null || echo 0)
    if [ "$actuel" != "$taille" ]; then
        echo "[ECHEC] $eco : $actuel octets sur $taille" >&2; exit 3
    fi
    empreinte=$(sha256sum "$f" | cut -d' ' -f1)
    printf '{"ecosysteme":"%s","url":"%s","publie":"%s","telecharge":"%s","octets":%s,"sha256":"%s"}\n' \
        "$eco" "$url" "$publie" "$(date -u +%Y-%m-%dT%H:%M:%SZ)" "$taille" "$empreinte" \
        | tee -a "$D/instantanes.jsonl"
done
echo "[FIN] archives dans $D"
