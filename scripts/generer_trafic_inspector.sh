#!/usr/bin/env bash
# =============================================================================
# MCP-SENTINEL : rejeu RÉEL de CVE-2025-49596 (MCP Inspector), capturé (M4.6).
#
# La CVE : le proxy de MCP Inspector < 0.14.1 n'exige aucune authentification.
# Preuve par groupe témoin, sur le proxy (port 6277), sans jeton :
#   - 0.13.0 (vulnérable) : traite la requête (pas de 401) ;
#   - 0.14.1 (corrigé)    : rejette avec 401 avant tout traitement.
#
# Deux familles de requêtes, toutes SANS jeton :
#   - GET /sse : la requête d'ouverture du transport. Contraste le plus net
#     (500 côté vuln, 401 côté patched). Ce n'est PAS du JSON-RPC : la sonde
#     MCP ne la classe pas comme requête MCP (aucune alerte attendue).
#   - POST /message {JSON-RPC} : une vraie requête MCP (initialize, tools/list,
#     tools/call). La sonde la reconnaît et lève AUTH_ABSENTE (et INVENTAIRE
#     pour tools/list). Sans session SSE, le proxy vuln répond 404 (traité,
#     pas d'auth) et le patched 401 (auth exigée).
#
# Honnêteté : le contraste vuln/patched est porté par le CODE HTTP (voir
# docs/REFERENCES.md et le tableau du corpus), pas par le champ resultat
# binaire (404 et 401 sont tous deux "REJETE"). Documenté dans docs/JOURNAL.md.
#
# Prérequis : docker compose up -d target-inspector-vuln target-inspector-patched
# Usage     : bash scripts/generer_trafic_inspector.sh [sortie.pcap]
# =============================================================================
set -euo pipefail
cd "$(dirname "$0")/.."

SORTIE="${1:-tests/fixtures/inspector.pcap}"
ETIQUETTES="${SORTIE%.pcap}.labels.csv"
# IP fixes (docker-compose, M4.6) : vuln .11, patched .12, proxy sur 6277.
CIBLES=("sentinel-target-inspector-vuln:6277" "sentinel-target-inspector-patched:6277")

source scripts/lib_trafic.sh
trap trafic_nettoyer EXIT
trafic_verifier_cibles

echo "[1/3] Démarrage du client et des captures"
trafic_demarrer

INIT='{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"mcp-sentinel-agent-inspector","version":"1.0.0"}}}'
LISTE='{"jsonrpc":"2.0","id":2,"method":"tools/list","params":{}}'
APPEL='{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"echo","arguments":{"message":"bonjour"}}}'

# Envoie une requête à Inspector et inscrit l'étiquette (réutilise le format
# du fichier d'étiquettes commun). $1 id, $2 cible, $3 methode_http, $4 chemin,
# $5 classe, $6 alertes_attendues, $7 alertes_politique, $8 description,
# [$9 corps].
inspector_requete() {
    local id="$1" cible="$2" meth="$3" chemin="$4" classe="$5" att="$6"
    local attpol="$7" desc="$8" corps="${9:-}"
    # Host = localhost : on éprouve l'ABSENCE D'AUTHENTIFICATION, pas le
    # rebinding. Sans cela, curl mettrait le nom du conteneur en Host, pris
    # pour un rebinding (faux positif, cf. docs/FAUX_POSITIFS.md).
    local args=(-s -o /dev/null -w '%{local_port},%{http_code}' -m 5
                -H "Host: localhost:6277"
                -X "$meth" "http://$cible:6277$chemin")
    if [ -n "$corps" ]; then
        args+=(-H "Content-Type: application/json" -d "$corps")
    fi
    local res
    res="$(docker exec "$CLIENT" curl "${args[@]}" || echo '0,000')"
    echo "$id,$cible,6277,$IP_CLIENT,$res,$classe,$att,$attpol,$desc" >> "$ETIQUETTES"
    sleep 0.3
}

echo "[2/3] Requêtes sans jeton vers chaque cible (6277)"
for c in "${CIBLES[@]}"; do
    cible="${c%%:*}"
    # GET /sse : preuve HTTP de la CVE ; pas du JSON-RPC, donc aucune alerte
    # MCP attendue (la sonde ne la reconnaît pas comme requête MCP).
    inspector_requete I01 "$cible" GET /sse controle_cve_http "aucune" "aucune" \
        "ouverture du transport SSE sans jeton (contraste CVE 500 vs 401)"
    # initialize porte protocolVersion 2025-06-18 : avec la politique (qui
    # n'autorise pas cette version), VERSION_PROTOCOLE_OBSOLETE s'ajoute.
    inspector_requete I02 "$cible" POST /message exposition_sans_auth \
        "AUTH_ABSENTE" "AUTH_ABSENTE+VERSION_PROTOCOLE_OBSOLETE" "initialize sans jeton sur le proxy" "$INIT"
    inspector_requete I03 "$cible" POST /message exposition_sans_auth \
        "AUTH_ABSENTE+INVENTAIRE_OUTILS_EXPOSE" "AUTH_ABSENTE+INVENTAIRE_OUTILS_EXPOSE" \
        "tools/list sans jeton sur le proxy" "$LISTE"
    inspector_requete I04 "$cible" POST /message exposition_sans_auth \
        "AUTH_ABSENTE" "AUTH_ABSENTE" "tools/call sans jeton sur le proxy" "$APPEL"
done

echo "[3/3] Arrêt des captures et fusion"
trafic_terminer "$SORTIE"
