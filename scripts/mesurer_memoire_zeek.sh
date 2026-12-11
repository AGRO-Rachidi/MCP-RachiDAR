#!/usr/bin/env bash
# =============================================================================
# MCP-SENTINEL : ce que mesure vraiment la "mémoire de Zeek" (M9.0).
#
# Constat : le pic mémoire publié par scripts/mesurer_debit_reel.sh valait
# 492 à 562 Mo en M6.1 et 108 Mo en M8.1, même script, mêmes données. Ce script
# lit `memory.peak` du CGROUP du conteneur : il compte TOUT ce qui est facturé
# au conteneur, y compris le CACHE DE FICHIERS (la capture lue) et les fichiers
# en mémoire (journaux écrits dans un tmpfs). Or, sous Linux (cgroup v2), une page
# de cache est facturée au PREMIER groupe qui la charge : si la capture est déjà
# en cache (lue avant par l'hôte ou par un autre conteneur), le conteneur Zeek ne
# la paie pas.
#
# Hypothèse testée ici : l'écart vient de l'état du cache, pas de Zeek. On
# mesure, pour chaque passage :
#   - VmHWM : le pic de mémoire résidente du PROCESSUS zeek (lu dans /proc) ;
#   - memory.peak : le pic du conteneur (ce que publiaient M6.1 et M8.1) ;
#   - à la fin, la composition du conteneur : anon (mémoire propre), file
#     (cache de fichiers), shmem (tmpfs des journaux).
# Deux états : FROID (cache de la capture vidé juste avant, sans root, par
# posix_fadvise(DONTNEED), vérifié par fincore) et CHAUD (capture
# déjà chargée par le passage précédent).
#
# Usage : bash scripts/mesurer_memoire_zeek.sh [capture.pcap]
# =============================================================================
set -uo pipefail
cd "$(dirname "$0")/.."
ROOT="$PWD"
PCAP="${1:-donnees_tierces/ctu-normal-32/2017-05-02_normal.pcap}"
REPS="${REPS:-3}"
IMG="zeek/zeek:9.0.0"

[ -f "$PCAP" ] || { echo "capture absente : $PCAP" >&2; exit 1; }
dispo_ko=$(awk '/MemAvailable/{print $2}' /proc/meminfo)
[ "$dispo_ko" -lt 1048576 ] && { echo "[ARRET] memoire < 1 Go" >&2; exit 2; }

cache_mo() { fincore -b -n -o RES "$PCAP" | awk '{printf "%.0f", $1/1e6}'; }

passage() {  # $1 = std|pkg -> une ligne de résultats
    local extra=""
    [ "$1" = pkg ] && extra="/data/zeek-mcp-sentinel/scripts"
    docker run --rm --user "$(id -u):$(id -g)" -v "$ROOT:/data:ro" --tmpfs /out:mode=1777 -w /out \
        --entrypoint sh "$IMG" -c "
        zeek -C -r /data/$PCAP $extra LogAscii::use_json=T >/dev/null 2>&1 &
        pid=\$!; hwm=0
        # VmHWM ne fait que croître : le dernier relevé avant la fin est le pic.
        while kill -0 \$pid 2>/dev/null; do
            v=\$(awk '/VmHWM/{print \$2}' /proc/\$pid/status 2>/dev/null)
            [ -n \"\$v\" ] && [ \"\$v\" -gt \"\$hwm\" ] && hwm=\$v
            sleep 0.5
        done
        echo HWM_KO \$hwm
        echo PEAK_O \$(cat /sys/fs/cgroup/memory.peak)
        grep -E '^(anon|file|shmem) ' /sys/fs/cgroup/memory.stat"
}

printf "%-4s %-6s %4s | %14s %16s | %8s %8s %8s\n" conf cache rep "cache_avant_Mo" "zeek_VmHWM_Mo" "peak_Mo" "file_Mo" "shmem_Mo"
for conf in std pkg; do
    for i in $(seq 1 "$REPS"); do
        for etat in froid chaud; do
            if [ "$etat" = froid ]; then
                # posix_fadvise(DONTNEED) : retire du cache les pages de CE
                # fichier, sans droits root (vérifié : 0 octet restant ; le
                # "dd iflag=nocache" de uutils en laissait une partie).
                "$HOME/anaconda3/bin/python" -c "import os,sys; fd=os.open(sys.argv[1],os.O_RDONLY); os.posix_fadvise(fd,0,0,os.POSIX_FADV_DONTNEED); os.close(fd)" "$PCAP"
            fi
            avant=$(cache_mo)
            out=$(passage "$conf")
            hwm=$(echo "$out" | awk '/HWM_KO/{printf "%.0f", $2/1024}')
            peak=$(echo "$out" | awk '/PEAK_O/{printf "%.0f", $2/1e6}')
            file=$(echo "$out" | awk '/^file /{printf "%.0f", $2/1e6}')
            shm=$(echo "$out" | awk '/^shmem /{printf "%.0f", $2/1e6}')
            printf "%-4s %-6s %4s | %14s %16s | %8s %8s %8s\n" "$conf" "$etat" "$i" "$avant" "$hwm" "$peak" "$file" "$shm"
        done
    done
done
