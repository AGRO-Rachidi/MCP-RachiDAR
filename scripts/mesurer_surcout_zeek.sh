#!/usr/bin/env bash
# =============================================================================
# MCP-SENTINEL : surcoût du paquet Zeek, mesuré en ORDRE TOURNANT (2026-12-11).
#
# Pourquoi un second banc : mesurer_debit_reel.sh passe toujours « Zeek seul » en
# premier ; un effet d'ordre (cache, température du processeur) peut donc se faire
# passer pour un surcoût, ou le cacher. Ici chaque tour essaie toutes les
# configurations et l'ordre change à chaque tour. Le nombre de lignes de http.log est
# affiché : un passage où Zeek n'a pas pu écrire ses journaux se voit.
# Usage : bash scripts/mesurer_surcout_zeek.sh [capture] [tours] [ancien_paquet]
#   ancien_paquet : dossier scripts/ d'une autre version (relatif à la racine), témoin.
# Sortie : une ligne par passage : tour config reel user sys (s) lignes_http
# =============================================================================
set -uo pipefail
cd "$(dirname "$0")/.."
C="${1:-donnees_tierces/ctu-normal-32/2017-05-02_normal.pcap}"; TOURS="${2:-6}"; ANCIEN="${3:-}"
[ -f "$C" ] || { echo "capture absente : $C" >&2; exit 1; }
cat "$C" > /dev/null                     # capture en cache avant le premier passage
CONFIGS=(seul paquet); [ -n "$ANCIEN" ] && CONFIGS=(seul ancien paquet)
N=${#CONFIGS[@]}
for ((t = 0; t < TOURS; t++)); do
    for ((i = 0; i < N; i++)); do
        m=${CONFIGS[$(((t + i) % N))]}
        case $m in seul) x="" ;; ancien) x="/data/$ANCIEN" ;; paquet) x="/data/zeek-mcp-sentinel/scripts" ;; esac
        r=$(docker run --rm --user "$(id -u):$(id -g)" -v "$PWD:/data:ro" --tmpfs /out:mode=1777 -w /out \
            --entrypoint bash zeek/zeek:9.0.0 -c "TIMEFORMAT='%R %U %S'; time zeek -C -r /data/$C $x LogAscii::use_json=T >/out/o 2>/out/e; wc -l < /out/http.log || echo AUCUN_JOURNAL" 2>&1 | tr '\n' ' ')
        echo "$((t + 1)) $m $r"
    done
done
