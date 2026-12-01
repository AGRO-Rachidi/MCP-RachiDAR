#!/usr/bin/env bash
# =============================================================================
# MCP-SENTINEL, M10.4 : campagne de fuzzing publiée.
#
# Lance tests/test_fuzz_parseurs.py avec le profil « campagne » (MCP_FUZZ_CAS cas
# au plus par cible) et les statistiques d'Hypothesis, qui donnent pour CHAQUE cible
# le nombre de cas réellement essayés et la raison de l'arrêt. Ce sont ces chiffres,
# et la durée mesurée ici, qui sont publiés (docs/FUZZING.md), pas une estimation.
# Usage : bash scripts/campagne_fuzz.sh [CAS_PAR_CIBLE]   (défaut 10000)
# Sortie : mesures/m10/fuzz/campagne_<date>.txt (non versionné)
# =============================================================================
set -u
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT"
CAS="${1:-10000}"
PY="${PY:-$HOME/anaconda3/bin/python}"
SORTIE="mesures/m10/fuzz/campagne_$(date -u +%Y%m%dT%H%M%SZ).txt"
mkdir -p mesures/m10/fuzz
{
    echo "date_debut=$(date -u +%FT%TZ) cas_par_cible=$CAS"
    echo "machine : $(nproc) coeurs, $(awk '/MemTotal/{printf "%.1f Go", $2/1048576}' /proc/meminfo)"
    echo "python : $("$PY" --version 2>&1) ; hypothesis : $("$PY" -c 'import hypothesis;print(hypothesis.__version__)')"
} > "$SORTIE"
debut=$(date +%s)
MCP_FUZZ_PROFIL=campagne MCP_FUZZ_CAS="$CAS" "$PY" -m pytest -p no:cacheprovider \
    tests/test_fuzz_parseurs.py --hypothesis-show-statistics -q >> "$SORTIE" 2>&1
code=$?
fin=$(date +%s)
echo "date_fin=$(date -u +%FT%TZ) duree_s=$((fin - debut)) code_pytest=$code" >> "$SORTIE"
echo "$SORTIE"
