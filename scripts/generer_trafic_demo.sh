#!/usr/bin/env bash
# =============================================================================
# MCP-SENTINEL : génération et capture d'un trafic MCP RÉEL dans le labo.
#
# Pourquoi ce script : le PCAP de démonstration de la mission 1 était forgé
# paquet par paquet. Un outil destiné à des industriels et un article
# scientifique demandent des données issues de vraies piles réseau : vraie
# poignée de main TCP, vrais serveurs MCP (SDK officiels), vraies réponses.
# Ce script fait parler un vrai client (curl) avec deux vraies cibles et
# enregistre ce qui passe sur le fil.
#
# Ce qui est réel et ce qui ne l'est pas (à dire dans l'article) :
#   - réel : les connexions TCP, les serveurs (SDK MCP TypeScript 1.23.0 et
#     1.24.0), les réponses, les codes HTTP, les horodatages ;
#   - généré par nous : le choix et l'ordre des requêtes. C'est du trafic de
#     laboratoire, pas du trafic d'entreprise. Ne jamais le présenter comme tel.
#
# Vérité terrain : chaque requête est écrite dans un fichier d'étiquettes
# (CSV) avec le port source TCP choisi par le noyau du client. Ce couple
# (IP client, port client) identifie le flux dans la capture SANS passer par
# l'outil évalué : l'étiquetage reste indépendant de la détection.
#
# Capture sans sudo : un conteneur tcpdump (image épinglée, voir
# scripts/capture/Dockerfile) est attaché à l'espace réseau de chaque cible
# (--network container:<cible>). Il voit le trafic de cette cible et rien
# d'autre. tcpdump écrit sur sa sortie standard, redirigée vers un fichier de
# l'hôte : le fichier appartient donc à l'utilisateur, pas à root.
#
# Les fonctions de capture et d'envoi sont dans scripts/lib_trafic.sh.
#
# Prérequis :
#   docker compose up -d target-dnsrebind-vuln target-dnsrebind-patched
#   docker build -t mcp-sentinel-capture:4.99.4 scripts/capture
#
# Usage :
#   bash scripts/generer_trafic_demo.sh [sortie.pcap]
#   (défaut : tests/fixtures/demo-mcp.pcap, étiquettes à côté en .labels.csv)
#
# Périmètre : tout le trafic reste sur le réseau Docker mcp-sentinel-net.
# Aucun hôte externe n'est contacté ; "evil.attacker.example" n'est qu'une
# VALEUR d'en-tête Host (domaine réservé .example, jamais résolu).
# =============================================================================
set -euo pipefail
cd "$(dirname "$0")/.."

SORTIE="${1:-tests/fixtures/demo-mcp.pcap}"
ETIQUETTES="${SORTIE%.pcap}.labels.csv"

# Cibles : une vulnérable ET son témoin corrigé, soumis aux mêmes requêtes :
# c'est le principe du groupe témoin.
CIBLES=("sentinel-target-dnsrebind-vuln:6300" "sentinel-target-dnsrebind-patched:6301")

source scripts/lib_trafic.sh
trap trafic_nettoyer EXIT
trafic_verifier_cibles

echo "[1/3] Démarrage du client et des captures"
trafic_demarrer

# Corps JSON-RPC (ancienne époque du protocole : poignée de main initialize,
# version 2025-06-18 que les SDK 1.23/1.24 savent négocier).
V="2025-06-18"
INIT='{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"'$V'","capabilities":{},"clientInfo":{"name":"mcp-sentinel-client-demo","version":"1.0.0"}}}'
INITIALISE='{"jsonrpc":"2.0","method":"notifications/initialized"}'
LISTE='{"jsonrpc":"2.0","id":2,"method":"tools/list","params":{}}'
APPEL='{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"echo","arguments":{"message":"bonjour"}}}'
PV="MCP-Protocol-Version: $V"

echo "[2/3] Envoi de la séquence MCP vers chaque cible"
for c in "${CIBLES[@]}"; do
    cible="${c%%:*}"; port="${c##*:}"
    lh="localhost:$port"
    # Colonne 7 : alertes que les règles DOIVENT lever d'après leur définition
    # (docs/REFERENCES.md), sans politique. La sonde juge la requête, pas la
    # réponse : l'attendu est le même pour la cible vulnérable et le témoin.
    # Colonne 8 : ensemble attendu AVEC policy/mcp_autorises.yml, où seule la
    # cible vulnérable est déclarée (avec son nom DNS interne) et où 2025-06-18
    # n'est pas une version autorisée (VPO = VERSION_PROTOCOLE_OBSOLETE).
    if [ "$port" = "6300" ]; then L08_POL="VERSION_PROTOCOLE_OBSOLETE"; else L08_POL="REBINDING_DNS+VERSION_PROTOCOLE_OBSOLETE"; fi
    trafic_requete L01 "$cible" "$port" "$lh" non exposition_sans_auth "AUTH_ABSENTE" \
        "AUTH_ABSENTE+VERSION_PROTOCOLE_OBSOLETE" "initialize sans authentification" "$INIT"
    trafic_requete L02 "$cible" "$port" "$lh" non exposition_sans_auth "AUTH_ABSENTE" \
        "AUTH_ABSENTE+VERSION_PROTOCOLE_OBSOLETE" "notification initialized sans authentification" "$INITIALISE" "$PV"
    trafic_requete L03 "$cible" "$port" "$lh" non exposition_sans_auth "AUTH_ABSENTE+INVENTAIRE_OUTILS_EXPOSE" \
        "AUTH_ABSENTE+INVENTAIRE_OUTILS_EXPOSE+VERSION_PROTOCOLE_OBSOLETE" "tools/list sans authentification" "$LISTE" "$PV"
    trafic_requete L04 "$cible" "$port" "$lh" oui sain "aucune" \
        "VERSION_PROTOCOLE_OBSOLETE" "tools/list authentifié" "$LISTE" "$PV"
    trafic_requete L05 "$cible" "$port" "$lh" oui sain "aucune" \
        "VERSION_PROTOCOLE_OBSOLETE" "tools/call authentifié" "$APPEL" "$PV"
    trafic_requete L06 "$cible" "$port" "$lh" non exposition_sans_auth "AUTH_ABSENTE" \
        "AUTH_ABSENTE+VERSION_PROTOCOLE_OBSOLETE" "tools/call sans authentification" "$APPEL" "$PV"
    trafic_requete L07 "$cible" "$port" "evil.attacker.example:$port" oui attaque_rebinding "REBINDING_DNS" \
        "REBINDING_DNS+VERSION_PROTOCOLE_OBSOLETE" "tools/list avec Host usurpé (rebinding DNS)" "$LISTE" "$PV"
    trafic_requete L08 "$cible" "$port" "$cible:$port" oui benin_host_interne "REBINDING_DNS (faux positif attendu)" \
        "$L08_POL" "tools/list avec le nom DNS interne légitime du serveur" "$LISTE" "$PV"
done

echo "[3/3] Arrêt des captures et fusion"
trafic_terminer "$SORTIE"
