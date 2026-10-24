#!/usr/bin/env bash
# =============================================================================
# MCP-SENTINEL : production de VRAIS journaux Zeek à partir d'une capture.
#
# Pourquoi : les journaux Zeek de la mission 1 étaient écrits à la main. Ici,
# c'est Zeek lui-même (image officielle, version figée) qui lit la capture
# réelle et écrit les journaux, avec et sans le paquet zeek-mcp-sentinel, pour
# pouvoir comparer ce que voit un Zeek standard et un Zeek enrichi.
#
# Usage :
#   bash scripts/generer_logs_zeek.sh [capture.pcap] [dossier_sortie]
#   (défaut : tests/fixtures/demo-mcp.pcap -> tests/fixtures/zeek/)
#
# Options Zeek utilisées :
#   -C                    ignorer les sommes de contrôle : dans un conteneur,
#                         la carte réseau virtuelle les délègue souvent
#                         (offloading), elles paraissent donc fausses à la
#                         capture alors que le trafic est correct ;
#   LogAscii::use_json=T  sortie JSON (une ligne = un objet), plus simple à
#                         ingérer par un SIEM que le TSV par défaut.
# --user : les fichiers produits appartiennent à l'utilisateur, pas à root.
# =============================================================================
set -euo pipefail
cd "$(dirname "$0")/.."

PCAP="${1:-tests/fixtures/demo-mcp.pcap}"
SORTIE="${2:-tests/fixtures/zeek}"
IMAGE="zeek/zeek:9.0.0"
TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT
mkdir -p "$SORTIE" "$TMP/std" "$TMP/pkg" "$TMP/tsv"

zeek_run() {  # dossier, arguments supplémentaires...
    local dossier="$1"; shift
    docker run --rm --user "$(id -u):$(id -g)" -v "$PWD:/data:ro" \
        -v "$TMP/$dossier:/out" -w /out "$IMAGE" \
        zeek -C -r "/data/$PCAP" "$@"
}

echo "[1/3] Zeek standard (sans paquet), JSON"
zeek_run std LogAscii::use_json=T
echo "[2/3] Zeek + zeek-mcp-sentinel, JSON"
zeek_run pkg /data/zeek-mcp-sentinel/scripts LogAscii::use_json=T
echo "[3/3] Zeek + zeek-mcp-sentinel, TSV (format par défaut de Zeek)"
zeek_run tsv /data/zeek-mcp-sentinel/scripts

cp "$TMP/std/http.log" "$SORTIE/http_standard.log"
cp "$TMP/pkg/http.log" "$SORTIE/http.log"
cp "$TMP/pkg/conn.log" "$SORTIE/conn.log"
cp "$TMP/tsv/http.log" "$SORTIE/http.tsv.log"
echo "Journaux écrits dans $SORTIE (http.log, http.tsv.log, http_standard.log, conn.log)"
