# =============================================================================
# MCP-SENTINEL : fonctions communes de génération et de capture de trafic réel.
#
# Pourquoi une bibliothèque : plusieurs scripts (trafic de démonstration,
# trafic révision 2026-07-28, jeu de données) capturent de la même façon. Un
# seul endroit pour la capture évite qu'une correction (par exemple l'attente
# de "listening on", ajoutée après une capture incomplète) soit oubliée dans
# l'un d'eux.
#
# À charger avec "source scripts/lib_trafic.sh" après avoir défini :
#   CIBLES      tableau "conteneur:port"
#   ETIQUETTES  chemin du CSV de vérité terrain
# =============================================================================

IMAGE_CAPTURE="mcp-sentinel-capture:4.99.4"
IMAGE_CLIENT="curlimages/curl:8.10.1"
CLIENT="sentinel-client-trafic"
RESEAU="mcp-sentinel-net"
TMP_TRAFIC="$(mktemp -d)"

trafic_nettoyer() {
    # Arrêt propre même en cas d'erreur : tcpdump reçoit SIGTERM et vide son
    # tampon, puis les conteneurs jetables (--rm) disparaissent d'eux-mêmes.
    local noms=("$CLIENT")
    for j in "${!CIBLES[@]}"; do noms+=("sentinel-capture-$j"); done
    docker stop -t 3 "${noms[@]}" >/dev/null 2>&1 || true
    rm -rf "$TMP_TRAFIC"
}

trafic_verifier_cibles() {
    for c in "${CIBLES[@]}"; do
        local nom="${c%%:*}"
        if [ "$(docker inspect -f '{{.State.Running}}' "$nom" 2>/dev/null)" != "true" ]; then
            echo "[ERREUR] la cible $nom ne tourne pas (docker compose up -d ...)" >&2
            exit 1
        fi
    done
}

# Démarre le client (même IP pour toutes les requêtes, comme un agent réel)
# et un tcpdump par cible, attaché à l'espace réseau de la cible.
trafic_demarrer() {
    docker run -d --rm --name "$CLIENT" --network "$RESEAU" \
        --entrypoint sleep "$IMAGE_CLIENT" 900 >/dev/null
    local i=0
    for c in "${CIBLES[@]}"; do
        local nom="${c%%:*}" port="${c##*:}"
        # --init : tcpdump n'est pas le processus 1, il reçoit donc SIGTERM.
        # -U : écriture paquet par paquet ; -s 0 : paquets entiers (le corps
        # JSON-RPC doit rester lisible).
        docker run --rm --init --name "sentinel-capture-$i" \
            --network "container:$nom" "$IMAGE_CAPTURE" \
            -i eth0 -U -s 0 -w - "tcp port $port" \
            > "$TMP_TRAFIC/cible-$i.pcap" 2>"$TMP_TRAFIC/cible-$i.err" &
        i=$((i + 1))
    done
    # Attendre que CHAQUE tcpdump écoute vraiment avant le premier paquet : un
    # simple "sleep" a déjà fait manquer 4 connexions sur 8 (machine chargée).
    for j in $(seq 0 $((i - 1))); do
        for _ in $(seq 1 60); do
            grep -q "listening on" "$TMP_TRAFIC/cible-$j.err" 2>/dev/null && break
            sleep 0.5
        done
        if ! grep -q "listening on" "$TMP_TRAFIC/cible-$j.err" 2>/dev/null; then
            echo "[ERREUR] la capture $j n'a pas démarré" >&2
            exit 1
        fi
    done
    sleep 1
    IP_CLIENT="$(docker inspect -f "{{(index .NetworkSettings.Networks \"$RESEAU\").IPAddress}}" "$CLIENT")"
    echo "scenario,cible,port_serveur,ip_client,port_client,code_http,classe,alertes_attendues,alertes_politique_attendues,description" > "$ETIQUETTES"
}

# Envoie une requête MCP réelle et l'inscrit dans le fichier d'étiquettes.
# Arguments : id cible port host auth(oui|non) classe alertes_attendues
#             alertes_politique_attendues description corps [en-têtes...]
# Le port source TCP renvoyé par curl (%{local_port}) est la clé du flux :
# il relie l'étiquette au trafic capturé sans passer par la sonde évaluée.
trafic_requete() {
    local id="$1" cible="$2" port="$3" host="$4" auth="$5" classe="$6"
    local attendu="$7" attendu_pol="$8" description="$9" corps="${10}"
    shift 10
    local args=(-s -o /dev/null -w '%{local_port},%{http_code}'
                -X POST "http://$cible:$port/mcp"
                -H "Host: $host"
                -H "Content-Type: application/json"
                -H "Accept: application/json, text/event-stream")
    if [ "$auth" = "oui" ]; then
        # Jeton factice : les cibles ne le vérifient pas, mais sa PRÉSENCE sur
        # le fil est exactement ce que la règle AUTH_ABSENTE observe.
        args+=(-H "Authorization: Bearer jeton-factice-du-labo")
    fi
    for h in "$@"; do args+=(-H "$h"); done
    local resultat
    # -D : en-têtes de réponse gardés dans le client, pour lire l'éventuel
    # Mcp-Session-Id (époque héritée avec sessions, par exemple mcp-pinot).
    resultat="$(docker exec "$CLIENT" curl -D /tmp/entetes "${args[@]}" -d "$corps")"
    SESSION_ID="$(docker exec "$CLIENT" sh -c \
        "grep -i '^mcp-session-id:' /tmp/entetes | cut -d' ' -f2 | tr -d '\r'" || true)"
    echo "$id,$cible,$port,$IP_CLIENT,$resultat,$classe,$attendu,$attendu_pol,$description" >> "$ETIQUETTES"
    sleep 0.3
}

# Arrête les captures et fusionne les fichiers par horodatage.
trafic_terminer() {
    local sortie="$1"
    sleep 2
    for j in "${!CIBLES[@]}"; do docker stop -t 3 "sentinel-capture-$j" >/dev/null 2>&1 || true; done
    wait || true
    python3 scripts/fusionner_pcap.py "$sortie" "$TMP_TRAFIC"/cible-*.pcap
    echo "      Capture    : $sortie ($(stat -c %s "$sortie") octets)"
    echo "      Étiquettes : $ETIQUETTES ($(($(wc -l < "$ETIQUETTES") - 1)) requêtes)"
}
