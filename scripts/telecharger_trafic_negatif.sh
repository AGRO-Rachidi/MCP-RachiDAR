#!/usr/bin/env bash
# =============================================================================
# MCP-RachiDAR : téléchargement du trafic NÉGATIF tiers (M4.4).
#
# Pourquoi : mesurer les faux positifs sur des données que nous n'avons PAS
# produites. Vérité terrain : la capture date de 2017, avant la création de
# MCP (novembre 2024) ; elle ne contient donc aucun serveur MCP, et toute
# alerte MCP y est un faux positif.
#
# Source : Stratosphere Lab, Malware Capture Facility Project (CVUT, Prague),
# capture CTU-Normal-32 (2017-05-02, navigation normale vers des sites
# populaires, PCAP complet avec contenu).
#   https://mcfp.felk.cvut.cz/publicDatasets/CTU-Normal-32/
# Conditions (README de la capture) : « You are free to use these files as
# long as you reference this project and the authors as follows: Garcia,
# Sebastian. Malware Capture Facility Project. Retrieved from
# https://stratosphereips.org ». Aucune redistribution par nous : les données
# restent dans donnees_tierces/ (ignoré par Git) ; seuls ce script, les
# empreintes et les résultats sont versionnés.
#
# Pourquoi pas CIC-IDS2017 (exemple de la consigne) : son téléchargement
# officiel exige un formulaire nominatif (nom, e-mail, organisation), à
# remplir par AGRO lui-même ; la journée bénigne pèse environ 11 Go.
#
# Usage : bash scripts/telecharger_trafic_negatif.sh [URL] [FICHIER] [TAILLE]
#   Sans argument : capture CTU-Normal-32 (M4.4, défaut, reprenable).
#   Avec arguments : toute autre capture de la MÊME source Stratosphere (même
#   citation), par ex. CTU-Normal-23 pour le second négatif tiers (M6.2). La
#   TAILLE attendue (Content-Length) sert de garde-fou d'intégrité.
# Reprenable (boucle curl -C -).
# =============================================================================
set -euo pipefail
cd "$(dirname "$0")/.."

URL="${1:-https://mcfp.felk.cvut.cz/publicDatasets/CTU-Normal-32/2017-05-02_normal.pcap}"
FICHIER="${2:-donnees_tierces/ctu-normal-32/2017-05-02_normal.pcap}"
TAILLE_ATTENDUE="${3:-862264590}"   # Content-Length annoncé par le serveur
DOSSIER="$(dirname "$FICHIER")"
LIMITE_OCTETS=$((15 * 1024 * 1024 * 1024))   # arrêt prévu par la mission

mkdir -p "$DOSSIER"
[ "$TAILLE_ATTENDUE" -lt "$LIMITE_OCTETS" ] || { echo "Trop volumineux" >&2; exit 1; }

# VERROU (corrige un défaut de la session du 2026-10-28) : empêcher deux
# instances d'écrire le même fichier en parallèle, ce qui le corrompait
# (taille gonflée au-delà de l'attendu). flock -n échoue si un autre
# téléchargement tient déjà le verrou.
exec 9>"$DOSSIER/.verrou"
if ! flock -n 9; then
    echo "[INFO] un téléchargement est déjà en cours (verrou tenu) ; abandon." >&2
    exit 0
fi

# Garde-fou : un fichier plus gros que l'attendu est corrompu (reprise fautive
# d'une version antérieure) ; on repart de zéro plutôt que d'appondre.
if [ -f "$FICHIER" ] && [ "$(stat -c %s "$FICHIER")" -gt "$TAILLE_ATTENDUE" ]; then
    echo "[INFO] fichier plus gros que prévu (corrompu) : réinitialisation." >&2
    rm -f "$FICHIER"
fi
df -h / | tail -1

# Reprise par BOUCLE que nous contrôlons (réseau instable, 2026-10-29). Chaque
# itération lance un curl -C - SIMPLE : il calcule l'offset depuis la taille
# réellement présente sur le disque et APPEND. On évite --retry-all-errors, qui
# faisait repartir curl de l'offset initial et TRONQUAIT le fichier. Le serveur
# honore les requêtes Range (206 Accept-Ranges), donc curl -C - ne retombe
# jamais sur un 200 tronquant. Garde explicite : on refuse toute régression de
# taille. Le verrou plus haut garantit une seule reprise à la fois.
while :; do
    avant=$(stat -c %s "$FICHIER" 2>/dev/null || echo 0)
    if [ "$avant" -ge "$TAILLE_ATTENDUE" ]; then break; fi
    curl -fsS -L -C - -o "$FICHIER" "$URL" && break || true
    apres=$(stat -c %s "$FICHIER" 2>/dev/null || echo 0)
    if [ "$apres" -lt "$avant" ]; then
        echo "[AVERT] régression de taille $avant -> $apres : reprise non honorée." >&2
    fi
    echo "[INFO] reprise interrompue à $apres octets ; nouvel essai dans 5 s." >&2
    sleep 5
done

TAILLE=$(stat -c %s "$FICHIER")
if [ "$TAILLE" -ne "$TAILLE_ATTENDUE" ]; then
    echo "[ERREUR] taille $TAILLE, attendu $TAILLE_ATTENDUE" >&2
    exit 1
fi
sha256sum "$FICHIER" | tee "$DOSSIER/SHA256SUMS"
