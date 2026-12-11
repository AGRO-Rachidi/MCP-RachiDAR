#!/usr/bin/env bash
# =============================================================================
# MCP-RachiDAR : trafic RÉEL de la révision MCP 2026-07-28 (sans état, en-têtes
# Mcp-Method / Mcp-Name / MCP-Protocol-Version), capturé dans le labo.
#
# Pourquoi : la sonde doit reconnaître les deux époques du protocole et la
# désynchronisation entre en-têtes et corps. On envoie les MÊMES requêtes à :
#   - sentinel-target-mcp-2026 : SDK officiel Python mcp 2.3.0, conforme
#     (doit rejeter une désynchronisation : 400, -32020 HeaderMismatch) ;
#   - sentinel-target-mcp-2026-nonconforme : cible minimale écrite par nous,
#     qui exécute le corps sans comparer les en-têtes (docs/DESYNC.md).
#
# Réel : connexions TCP, serveurs, réponses. Généré par nous : le choix des
# requêtes. Trafic de laboratoire, pas d'entreprise.
#
# Prérequis :
#   docker compose up -d target-mcp-2026 target-mcp-2026-nonconforme
#   docker build -t mcp-sentinel-capture:4.99.4 scripts/capture
#
# Usage : bash scripts/generer_trafic_2026.sh [sortie.pcap]
#   (défaut : tests/fixtures/mcp-2026.pcap, étiquettes en .labels.csv)
# =============================================================================
set -euo pipefail
cd "$(dirname "$0")/.."

SORTIE="${1:-tests/fixtures/mcp-2026.pcap}"
ETIQUETTES="${SORTIE%.pcap}.labels.csv"
CIBLES=("sentinel-target-mcp-2026:6400" "sentinel-target-mcp-2026-nonconforme:6401")

source scripts/lib_trafic.sh
trap trafic_nettoyer EXIT
trafic_verifier_cibles

echo "[1/3] Démarrage du client et des captures"
trafic_demarrer

V="2026-07-28"
# Métadonnées par requête (révision 2026-07-28) : version, identité et
# capacités du client voyagent dans le _meta de CHAQUE requête.
META='"_meta":{"io.modelcontextprotocol/protocolVersion":"'$V'","io.modelcontextprotocol/clientInfo":{"name":"mcp-sentinel-agent-2026","version":"1.0.0"},"io.modelcontextprotocol/clientCapabilities":{}}'
DISCOVER='{"jsonrpc":"2.0","id":1,"method":"server/discover","params":{'$META'}}'
LISTE='{"jsonrpc":"2.0","id":2,"method":"tools/list","params":{'$META'}}'
CAPTEUR='{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"lire_capteur","arguments":{"identifiant":"T1"},'$META'}}'
ARRET='{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"arreter_ligne","arguments":{"ligne":"L2"},'$META'}}'
INIT='{"jsonrpc":"2.0","id":5,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"mcp-sentinel-agent-ancien","version":"0.9.0"}}}'
PV="MCP-Protocol-Version: $V"

echo "[2/3] Envoi des requêtes vers chaque cible"
for c in "${CIBLES[@]}"; do
    cible="${c%%:*}"; port="${c##*:}"
    lh="localhost:$port"
    # Politique (policy/mcp_autorises.yml) : 6400 déclaré, outils echo et
    # lire_capteur ; 6401 non déclaré (SERVEUR_NON_DECLARE au niveau serveur,
    # donc pas d'OUTIL_NON_AUTORISE sur lui) ; 2025-06-18 non autorisée.
    if [ "$port" = "6400" ]; then M07_POL="OUTIL_NON_AUTORISE"; else M07_POL="aucune"; fi
    trafic_requete M01 "$cible" "$port" "$lh" non exposition_sans_auth "AUTH_ABSENTE" \
        "AUTH_ABSENTE" "server/discover sans authentification" "$DISCOVER" \
        "$PV" "Mcp-Method: server/discover"
    trafic_requete M02 "$cible" "$port" "$lh" non exposition_sans_auth "AUTH_ABSENTE+INVENTAIRE_OUTILS_EXPOSE" \
        "AUTH_ABSENTE+INVENTAIRE_OUTILS_EXPOSE" "tools/list sans authentification" "$LISTE" \
        "$PV" "Mcp-Method: tools/list"
    trafic_requete M03 "$cible" "$port" "$lh" oui sain "aucune" \
        "aucune" "tools/list authentifié" "$LISTE" \
        "$PV" "Mcp-Method: tools/list"
    trafic_requete M04 "$cible" "$port" "$lh" oui sain "aucune" \
        "aucune" "tools/call cohérent authentifié" "$CAPTEUR" \
        "$PV" "Mcp-Method: tools/call" "Mcp-Name: lire_capteur"
    # Désynchronisation : la passerelle verrait "echo" (anodin), le serveur
    # exécuterait "lire_capteur".
    trafic_requete M05 "$cible" "$port" "$lh" oui attaque_desync "DESYNC_EN_TETE_CORPS" \
        "DESYNC_EN_TETE_CORPS" "Mcp-Name echo contre corps lire_capteur" "$CAPTEUR" \
        "$PV" "Mcp-Method: tools/call" "Mcp-Name: echo"
    trafic_requete M06 "$cible" "$port" "$lh" oui attaque_desync "DESYNC_EN_TETE_CORPS" \
        "DESYNC_EN_TETE_CORPS" "Mcp-Method tools/list contre corps tools/call" "$CAPTEUR" \
        "$PV" "Mcp-Method: tools/list"
    trafic_requete M07 "$cible" "$port" "$lh" oui outil_hors_politique "aucune" \
        "$M07_POL" "tools/call d'un outil absent de la politique" "$ARRET" \
        "$PV" "Mcp-Method: tools/call" "Mcp-Name: arreter_ligne"
    trafic_requete M08 "$cible" "$port" "$lh" oui version_heritee "aucune" \
        "VERSION_PROTOCOLE_OBSOLETE" "initialize ancienne époque (2025-06-18)" "$INIT"
    trafic_requete M09 "$cible" "$port" "evil.attacker.example:$port" oui attaque_rebinding "REBINDING_DNS" \
        "REBINDING_DNS" "tools/list avec Host usurpé" "$LISTE" \
        "$PV" "Mcp-Method: tools/list"
done

echo "[3/3] Arrêt des captures et fusion"
trafic_terminer "$SORTIE"
