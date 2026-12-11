#!/usr/bin/env bash
# =============================================================================
# MCP-RachiDAR : débit RÉEL des sondes sur une grosse capture (M6.1).
#
# Objection traitée : le "24 Mb/s" annoncé venait de petites captures
# amplifiées où le COÛT FIXE (démarrage du conteneur + init de Zeek) dominait.
# Ici on mesure sur le jeu CTU COMPLET (862 Mo) en excluant ce coût fixe :
#   - le temps est pris À L'INTÉRIEUR du conteneur (exclut le démarrage Docker) ;
#   - on soustrait en plus un PASSAGE À VIDE (même commande sur une capture
#     minuscule) pour retirer l'init de Zeek et ne garder que le traitement.
# Trois répétitions, médiane. Deux configurations Zeek : SEUL (scripts par
# défaut) et AVEC notre paquet. Le SURCOÛT de notre paquet (débit perdu,
# mémoire en plus) est le chiffre principal. Même mesure pour la sonde Python.
#
# Débit = octets * 8 / temps_de_traitement (Mb/s décimaux).
# Usage : bash scripts/mesurer_debit_reel.sh [capture.pcap]
#   SANS_PYTHON=1 bash scripts/mesurer_debit_reel.sh   (Zeek seulement, M8.1)
#   défaut : donnees_tierces/ctu-normal-32/2017-05-02_normal.pcap
# =============================================================================
set -uo pipefail
cd "$(dirname "$0")/.."

GROS="${1:-donnees_tierces/ctu-normal-32/2017-05-02_normal.pcap}"
VIDE="datasets/mcp-rachidar-corpus-v1/negatifs-difficiles/negatif-geth.pcap"  # ~8 Ko
IMG_ZEEK="zeek/zeek:9.0.0"
REPS="${REPS:-3}"
PY="$HOME/anaconda3/bin/python"
RACINE="$PWD"

[ -f "$GROS" ] || { echo "capture absente : $GROS (lancer scripts/telecharger_trafic_negatif.sh)" >&2; exit 1; }
OCTETS=$(stat -c %s "$GROS")

mediane() { printf '%s\n' "$@" | sort -n | awk '{a[NR]=$1} END{print (NR%2)?a[(NR+1)/2]:(a[NR/2]+a[NR/2+1])/2}'; }
mbps() { awk -v o="$OCTETS" -v t="$1" 'BEGIN{ if(t<=0){print "NA"} else printf "%.1f", o*8/t/1e6 }'; }

# Temps (s) et pic mémoire (Mo) d'une passe Zeek dans le conteneur. $1 = chemin
# capture (relatif à la racine), $2 = "pkg" pour charger notre paquet, sinon seul.
zeek_passe() {
    local rel="$1" mode="$2" extra=""
    [ "$mode" = "pkg" ] && extra="/data/zeek-mcp-rachidar/scripts"
    # M9.0 : le pic MÉMOIRE publié est désormais celui du PROCESSUS zeek (VmHWM,
    # relevé toutes les 0,2 s dans /proc), et non plus memory.peak du conteneur,
    # qui inclut le cache de la capture lue et dépend donc de l'état du cache
    # (114 à 986 Mo mesurés pour un même Zeek à environ 160 Mo, voir
    # scripts/mesurer_memoire_zeek.sh). memory.peak reste affiché, à titre indicatif.
    local script="d=\$(date +%s.%N); zeek -C -r /data/$rel $extra LogAscii::use_json=T >/dev/null 2>&1 & pid=\$!; hwm=0; while kill -0 \$pid 2>/dev/null; do v=\$(awk '/VmHWM/{print \$2}' /proc/\$pid/status 2>/dev/null); [ -n \"\$v\" ] && [ \"\$v\" -gt \"\$hwm\" ] && hwm=\$v; sleep 0.2; done; f=\$(date +%s.%N); echo TEMPS \$d \$f; echo RSS \$hwm; echo PIC \$(cat /sys/fs/cgroup/memory.peak 2>/dev/null || echo 0); [ -s /out/conn.log ] || echo JOURNAUX_ABSENTS"
    docker run --rm --user "$(id -u):$(id -g)" -v "$RACINE:/data:ro" --tmpfs /out:mode=1777 -w /out \
        --entrypoint sh "$IMG_ZEEK" -c "$script"
}

temps_zeek() {  # $1 rel, $2 mode -> "temps pic_conteneur rss_zeek"
    local out t pic rss
    out=$(zeek_passe "$1" "$2")
    # 2026-12-11 : jusque-là /out appartenait à root et Zeek n'écrivait AUCUN journal,
    # sans que rien ne le dise. Un passage sans journaux ne rend plus de chiffre.
    case "$out" in *JOURNAUX_ABSENTS*) echo "ERREUR : Zeek n'a écrit aucun journal" >&2; echo "0 0 0"; return 1;; esac
    t=$(echo "$out" | awk '/TEMPS/{printf "%.3f", $3-$2}')
    pic=$(echo "$out" | awk '/PIC/{printf "%.0f", $2/1024/1024}')
    rss=$(echo "$out" | awk '/RSS/{printf "%.0f", $2/1024}')
    echo "$t $pic $rss"
}

echo "# Débit réel (M6.1)"
echo "Capture : $GROS ($OCTETS octets, $(awk "BEGIN{printf \"%.1f\", $OCTETS/1e6}") Mo décimaux)"
echo "Matériel : $(grep -m1 'model name' /proc/cpuinfo | cut -d: -f2 | sed 's/^ //'), $(awk '/MemTotal/{printf "%.1f Go", $2/1024/1024}' /proc/meminfo)"
echo "Date : $(date '+%Y-%m-%d %H:%M') ; $REPS répétitions, médiane. Temps pris dans le conteneur (démarrage Docker exclu), moins un passage à vide (init Zeek exclu)."
echo

for mode in std pkg; do
    label=$([ "$mode" = pkg ] && echo "Zeek + paquet" || echo "Zeek seul")
    tv=(); tg=(); pics=(); rsss=()
    for i in $(seq 1 $REPS); do
        read a _  < <(temps_zeek "$VIDE" "$mode"); tv+=("$a")
        read b pc rs < <(temps_zeek "$GROS" "$mode"); tg+=("$b"); pics+=("$pc"); rsss+=("$rs")
    done
    # Valeurs de chaque répétition (ajout M8.1) : l'étendue montre si un écart
    # entre configurations dépasse le bruit de la machine.
    echo "  [$label] répétitions : vide=(${tv[*]}) s  total=(${tg[*]}) s  zeek_rss_max=(${rsss[*]}) Mo  pic_conteneur=(${pics[*]}) Mo"
    mv=$(mediane "${tv[@]}"); mg=$(mediane "${tg[@]}"); mp=$(mediane "${pics[@]}"); mr=$(mediane "${rsss[@]}")
    proc=$(awk -v g="$mg" -v v="$mv" 'BEGIN{printf "%.3f", g-v}')
    echo "[$label] vide=${mv}s  total=${mg}s  traitement=${proc}s  débit=$(mbps "$proc") Mb/s  mémoire_zeek=${mr} Mo  (pic_conteneur, cache inclus, indicatif : ${mp} Mo)"
    # Le surcoût mémoire se calcule sur le processus zeek (M9.0), pas sur le
    # conteneur dont le pic dépend de l'état du cache de la capture.
    eval "T_$mode=$proc"; eval "M_$mode=$mr"
done

echo
# Surcoût du paquet : débit perdu et mémoire en plus.
awk -v tstd="${T_std:-0}" -v tpkg="${T_pkg:-0}" -v mstd="${M_std:-0}" -v mpkg="${M_pkg:-0}" -v o="$OCTETS" 'BEGIN{
  dstd=(tstd>0)?o*8/tstd/1e6:0; dpkg=(tpkg>0)?o*8/tpkg/1e6:0;
  printf "Surcoût du paquet : débit %.1f -> %.1f Mb/s (%.0f%% perdu), mémoire du processus zeek %.0f -> %.0f Mo (+%.0f Mo)\n", dstd, dpkg, (dstd>0?(1-dpkg/dstd)*100:0), mstd, mpkg, mpkg-mstd
}'

# SANS_PYTHON=1 : ne mesurer que Zeek (M8.1 : seul le paquet Zeek a changé
# depuis M6.1 ; la sonde Python, inchangée, prendrait environ 30 min de plus).
if [ "${SANS_PYTHON:-0}" = "1" ]; then
    echo "(sonde Python non mesurée : SANS_PYTHON=1)"
    exit 0
fi

echo
echo "## Sonde Python (PCAP), même fichier"
tpy=()
for i in $(seq 1 $REPS); do
    /usr/bin/time -v "$PY" analyzer/mcp_fingerprint.py "$GROS" -p policy/mcp_autorises.yml -o /dev/null >/dev/null 2>"/tmp/pytime.$$.$i"
    s=$(awk -F': ' '/Elapsed \(wall clock\)/{print $2}' "/tmp/pytime.$$.$i")
    sec=$(echo "$s" | awk -F: '{ if(NF==3) print $1*3600+$2*60+$3; else if(NF==2) print $1*60+$2; else print $1 }')
    rss=$(awk -F': ' '/Maximum resident set size/{print $2}' "/tmp/pytime.$$.$i")
    tpy+=("$sec"); echo "  rép $i : ${sec}s, RSS $((rss/1024)) Mo"
    rm -f "/tmp/pytime.$$.$i"
done
mpy=$(mediane "${tpy[@]}")
echo "Python médiane : ${mpy}s  débit=$(mbps "$mpy") Mb/s"
