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
IMAGE_CAPTURE="mcp-sentinel-capture:4.99.4"
IMAGE_CLIENT="curlimages/curl:8.10.1"
CLIENT="sentinel-client-demo"
RESEAU="mcp-sentinel-net"

# Cibles : nom du conteneur et port. Une vulnérable ET son témoin corrigé,
# soumis aux mêmes requêtes : c'est le principe du groupe témoin.
CIBLES=("sentinel-target-dnsrebind-vuln:6300" "sentinel-target-dnsrebind-patched:6301")

TMP="$(mktemp -d)"
nettoyer() {
    # Arrêt propre même en cas d'erreur : tcpdump reçoit SIGTERM et vide son
    # tampon, puis les conteneurs jetables (--rm) disparaissent d'eux-mêmes.
    docker stop -t 3 "$CLIENT" sentinel-capture-0 sentinel-capture-1 >/dev/null 2>&1 || true
    rm -rf "$TMP"
}
trap nettoyer EXIT

for c in "${CIBLES[@]}"; do
    nom="${c%%:*}"
    if [ "$(docker inspect -f '{{.State.Running}}' "$nom" 2>/dev/null)" != "true" ]; then
        echo "[ERREUR] la cible $nom ne tourne pas (docker compose up -d ...)" >&2
        exit 1
    fi
done

echo "[1/4] Démarrage du client et des captures"
# Le client reste en vie (sleep) pour que toutes les requêtes partent de la
# même adresse IP, comme un agent réel.
docker run -d --rm --name "$CLIENT" --network "$RESEAU" \
    --entrypoint sleep "$IMAGE_CLIENT" 600 >/dev/null

i=0
for c in "${CIBLES[@]}"; do
    nom="${c%%:*}"; port="${c##*:}"
    # --init : tcpdump n'est pas le processus 1 du conteneur, il reçoit donc
    # bien SIGTERM à l'arrêt et écrit les derniers paquets.
    # -U : écriture paquet par paquet (pas de perte si arrêt rapide).
    # -s 0 : paquets entiers (le corps JSON-RPC doit être lisible).
    docker run --rm --init --name "sentinel-capture-$i" \
        --network "container:$nom" "$IMAGE_CAPTURE" \
        -i eth0 -U -s 0 -w - "tcp port $port" > "$TMP/cible-$i.pcap" 2>"$TMP/cible-$i.err" &
    i=$((i + 1))
done
# Attendre que CHAQUE tcpdump écoute vraiment avant le premier paquet. Un
# simple "sleep" ne suffit pas : lors du premier essai, sur une machine
# chargée, une capture a démarré trop tard et manqué 4 connexions sur 8.
# tcpdump écrit "listening on ..." sur sa sortie d'erreur quand il est prêt.
for j in $(seq 0 $((i - 1))); do
    for _ in $(seq 1 60); do
        grep -q "listening on" "$TMP/cible-$j.err" 2>/dev/null && break
        sleep 0.5
    done
    if ! grep -q "listening on" "$TMP/cible-$j.err" 2>/dev/null; then
        echo "[ERREUR] la capture $j n'a pas démarré (voir $TMP/cible-$j.err)" >&2
        exit 1
    fi
done
sleep 1

IP_CLIENT="$(docker inspect -f "{{(index .NetworkSettings.Networks \"$RESEAU\").IPAddress}}" "$CLIENT")"
echo "scenario,cible,port_serveur,ip_client,port_client,code_http,classe,alertes_attendues,description" > "$ETIQUETTES"

# Envoie une requête MCP et l'inscrit dans le fichier d'étiquettes.
# Arguments : id cible port host auth(oui|non) classe alertes_attendues
#             description corps [en-têtes supplémentaires...]
requete() {
    local id="$1" cible="$2" port="$3" host="$4" auth="$5" classe="$6"
    local attendu="$7" description="$8" corps="$9"
    shift 9
    local args=(-s -o /dev/null -w '%{local_port},%{http_code}'
                -X POST "http://$cible:$port/mcp"
                -H "Host: $host"
                -H "Content-Type: application/json"
                -H "Accept: application/json, text/event-stream")
    if [ "$auth" = "oui" ]; then
        # Jeton factice : la cible ne le vérifie pas, mais sa PRÉSENCE sur le
        # fil est exactement ce que la règle AUTH_ABSENTE observe.
        args+=(-H "Authorization: Bearer jeton-factice-du-labo")
    fi
    for h in "$@"; do args+=(-H "$h"); done
    local resultat
    resultat="$(docker exec "$CLIENT" curl "${args[@]}" -d "$corps")"
    echo "$id,$cible,$port,$IP_CLIENT,$resultat,$classe,$attendu,$description" >> "$ETIQUETTES"
    sleep 0.3
}

# Corps JSON-RPC (ancienne époque du protocole : poignée de main initialize,
# version 2025-06-18 que les SDK 1.23/1.24 savent négocier).
V="2025-06-18"
INIT='{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"'$V'","capabilities":{},"clientInfo":{"name":"mcp-sentinel-client-demo","version":"1.0.0"}}}'
INITIALISE='{"jsonrpc":"2.0","method":"notifications/initialized"}'
LISTE='{"jsonrpc":"2.0","id":2,"method":"tools/list","params":{}}'
APPEL='{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"echo","arguments":{"message":"bonjour"}}}'
PV="MCP-Protocol-Version: $V"

echo "[2/4] Envoi de la séquence MCP vers chaque cible"
for c in "${CIBLES[@]}"; do
    cible="${c%%:*}"; port="${c##*:}"
    local_host="localhost:$port"
    # Les alertes attendues sont celles que les règles DOIVENT lever d'après
    # leur définition (docs/REFERENCES.md), qu'on soit sur la cible vulnérable
    # ou témoin : la sonde juge la requête, pas la réponse (limite discutée
    # dans tests/fixtures/README.md).
    requete L01 "$cible" "$port" "$local_host" non exposition_sans_auth "AUTH_ABSENTE" \
        "initialize sans authentification" "$INIT"
    requete L02 "$cible" "$port" "$local_host" non exposition_sans_auth "AUTH_ABSENTE" \
        "notification initialized sans authentification" "$INITIALISE" "$PV"
    requete L03 "$cible" "$port" "$local_host" non exposition_sans_auth "AUTH_ABSENTE+INVENTAIRE_OUTILS_EXPOSE" \
        "tools/list sans authentification" "$LISTE" "$PV"
    requete L04 "$cible" "$port" "$local_host" oui sain "aucune" \
        "tools/list authentifié" "$LISTE" "$PV"
    requete L05 "$cible" "$port" "$local_host" oui sain "aucune" \
        "tools/call authentifié" "$APPEL" "$PV"
    requete L06 "$cible" "$port" "$local_host" non exposition_sans_auth "AUTH_ABSENTE" \
        "tools/call sans authentification" "$APPEL" "$PV"
    requete L07 "$cible" "$port" "evil.attacker.example:$port" oui attaque_rebinding "REBINDING_DNS" \
        "tools/list avec Host usurpé (rebinding DNS)" "$LISTE" "$PV"
    requete L08 "$cible" "$port" "$cible:$port" oui benin_host_interne "REBINDING_DNS (faux positif attendu)" \
        "tools/list avec le nom DNS interne légitime du serveur" "$LISTE" "$PV"
done

echo "[3/4] Arrêt des captures et fusion"
sleep 2
docker stop -t 3 sentinel-capture-0 sentinel-capture-1 >/dev/null 2>&1 || true
wait || true
python3 scripts/fusionner_pcap.py "$SORTIE" "$TMP"/cible-*.pcap

echo "[4/4] Terminé"
echo "      Capture    : $SORTIE ($(stat -c %s "$SORTIE") octets)"
echo "      Étiquettes : $ETIQUETTES ($(($(wc -l < "$ETIQUETTES") - 1)) requêtes)"
