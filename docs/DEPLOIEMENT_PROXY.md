# Déployer la sonde « journal de proxy » devant un serveur MCP en TLS (M8.2)

## Le problème, et l'idée

Un serveur MCP exposé en HTTPS rend les sondes réseau aveugles au contenu : sans
point de déchiffrement, ni la sonde PCAP ni Zeek ne voient d'en-têtes ni de corps
(objection 1 de `docs/OBJECTIONS_RESTANTES.md`). Mesuré dans le labo : sur le
segment chiffré, Zeek ne produit qu'un `ssl.log` (version TLS, nom demandé), et
aucune alerte MCP n'est possible.

Mais en production, le TLS est presque toujours TERMINÉ par un proxy inverse
(nginx, Envoy, une passerelle) qui transmet ensuite la requête au serveur. Ce
proxy voit la requête en clair. Or la révision 2026-07-28 de MCP recopie dans des
EN-TÊTES ce qui n'était avant que dans le corps :

- `Mcp-Method` : la méthode JSON-RPC (`tools/list`, `tools/call`...) ;
- `Mcp-Name` : le nom de l'outil, du prompt ou de la ressource visé ;
- `MCP-Protocol-Version` : la version du protocole.

Le proxy peut donc journaliser ces en-têtes SANS lire le corps, avec la seule
présence d'un en-tête d'authentification. `analyzer/proxy_parser.py` lit ce
journal et applique les mêmes règles que les autres sondes (`mcp_common.py`).

Vérifié sur du vrai trafic : le client officiel Python (`mcp` 2.3.0, révision
2026-07-28) envoie bien `Mcp-Method` sur chaque requête, `Mcp-Name` sur un
`tools/call` et `MCP-Protocol-Version`.

## Ce que le proxy voit et ne voit pas (mesuré, banc M8.2)

Même trafic, cinq points d'observation : journal du proxy, Zeek et sonde PCAP
devant le proxy (segment chiffré), Zeek et sonde PCAP derrière le proxy (segment
en clair). Tableau complet : `docs/EVALUATION.md` (partie 6) et
`docs/proxy_m8_2/correspondance.md`.

| Information | Journal du proxy | Sonde devant le proxy (TLS) | Sonde derrière le proxy (clair) |
|---|---|---|---|
| Méthode, époque 2026-07-28 | oui (en-tête `Mcp-Method`) | non | oui (corps et en-tête) |
| Méthode, époque héritée | **non** (elle n'est que dans le corps) | non | oui (corps) |
| Nom d'outil, 2026-07-28 | oui (`Mcp-Name`, déclaratif) | non | oui (corps, qui fait foi) |
| Version du protocole | oui si l'en-tête est présent (toujours en 2026-07-28 ; après l'`initialize` à l'époque héritée) | non | oui |
| Présence d'authentification | oui (booléen, jamais la valeur) | non | oui |
| Host d'origine (rebinding) | **oui, et lui seul** si le proxy réécrit le Host | non | non si le Host est réécrit |
| Désynchronisation en-tête/corps | **non** (le corps est invisible) | non | oui |

Conséquences à connaître :

- **La désynchronisation trompe le proxy.** Avec `Mcp-Method: tools/list` et un
  corps `tools/call`, le proxy croit voir un inventaire (il lève
  INVENTAIRE_OUTILS_EXPOSE) alors que le serveur reçoit un appel d'outil. Un
  serveur conforme refuse cette requête (400, constaté) ; un serveur non
  conforme l'exécuterait. Seule une sonde qui lit le corps la détecte.
- **L'époque héritée échappe en grande partie au proxy.** Sans `Mcp-Method`, la
  méthode reste dans le corps : le proxy ne juge pas l'authentification d'une
  requête dont il ignore la méthode (« inconnu » n'est pas « absent »). Il voit
  encore une version obsolète portée par l'en-tête.
- **Réécrire le Host neutralise la protection anti-rebinding du serveur.** Dans
  le labo, le serveur n'accepte que ses noms internes : le proxy réécrit donc le
  Host. Un Host usurpé a alors été ACCEPTÉ (200), et seul le journal du proxy
  l'a vu. En production, c'est au proxy de refuser un Host inconnu : la
  configuration durcie ci-dessous le fait, et c'est TESTÉ (M9.0 : Host usurpé
  refusé par 421 et tentative toujours détectée).

## Configuration nginx (TESTÉE dans le labo, nginx 1.27.3)

Deux configurations testées sur le même banc (`scripts/banc_proxy.sh`) :

- `proxy/nginx/nginx-durci.conf` : **celle à déployer**. Un bloc serveur par
  défaut refuse (421) toute requête dont le Host n'est pas le nom public, AVANT
  le serveur MCP, et la journalise. Testée en M9.0 : le Host usurpé, accepté
  (200) avec la configuration permissive, est refusé (421) et la tentative reste
  détectée (REBINDING_DNS, `refusee_par_proxy`, sévérité MOYENNE) ; les sept
  autres scénarios gardent exactement les mêmes alertes (docs/EVALUATION.md,
  partie 6).
- `proxy/nginx/nginx.conf` : version PERMISSIVE du banc de M8.2, qui accepte tout
  Host. Elle sert à observer la détection ; ne pas la déployer telle quelle.

Contenu exact de la configuration durcie testée (extrait sans son en-tête de
commentaires). Pour un déploiement, adapter seulement le nom public
(`server_name`, ici `mcp-2026.lab`), les certificats (un vrai certificat ; le
bloc par défaut peut porter un certificat distinct) et l'adresse du serveur MCP
(`$amont`). Toute autre modification sort du périmètre testé.

```nginx
worker_processes 1;
events { worker_connections 256; }

http {
    # Présence d'un en-tête d'authentification, sans en garder la valeur. On
    # concatène les quatre en-têtes reconnus par mcp_common.AUTH_HEADERS : vide
    # = aucun présent. Seul le booléen sort de ce bloc.
    map "$http_authorization$http_x_api_key$http_x_auth_token$http_x_mcp_token"
        $mcp_auth_present {
        ""      "false";
        default "true";
    }

    # Journal JSON, une ligne par requête. escape=json protège contre une
    # valeur d'en-tête forgée (guillemets, retours à la ligne).
    log_format mcp_json escape=json
        '{"ts":$msec,'
        '"client_ip":"$remote_addr","client_port":"$remote_port",'
        '"server_addr":"$server_addr","server_port":"$server_port",'
        '"sni":"$ssl_server_name","tls":"$ssl_protocol",'
        '"host":"$host","method":"$request_method","uri":"$request_uri",'
        '"status":"$status","upstream_addr":"$upstream_addr",'
        '"upstream_status":"$upstream_status",'
        '"auth_present":$mcp_auth_present,'
        '"mcp_method_header":"$http_mcp_method",'
        '"mcp_name_header":"$http_mcp_name",'
        '"mcp_protocol_version":"$http_mcp_protocol_version",'
        '"request_length":"$request_length"}';

    access_log /var/log/nginx/mcp_access.log mcp_json;
    error_log  /var/log/nginx/error.log warn;

    # Bloc PAR DÉFAUT : tout Host autre que le nom public. La requête est quand
    # même JOURNALISÉE (même format), pour que la tentative reste visible.
    server {
        listen 443 ssl default_server;
        server_name _;
        ssl_certificate     /etc/nginx/certs/lab.crt;
        ssl_certificate_key /etc/nginx/certs/lab.key;
        ssl_protocols TLSv1.2 TLSv1.3;
        return 421;
    }

    server {
        listen 443 ssl;
        server_name mcp-2026.lab;
        ssl_certificate     /etc/nginx/certs/lab.crt;
        ssl_certificate_key /etc/nginx/certs/lab.key;
        ssl_protocols TLSv1.2 TLSv1.3;

        # Résolution du serveur à chaque requête (DNS interne de Docker) : nginx
        # ne s'arrête pas au démarrage si le serveur n'est pas encore là.
        resolver 127.0.0.11 valid=10s;
        set $amont http://sentinel-target-mcp-2026:6400;

        location / {
            proxy_pass $amont;
            # Host : nginx le RÉÉCRIT vers le nom interne du service (défaut
            # $proxy_host), car le serveur n'accepte que ses noms internes
            # (protection anti-rebinding du SDK). Conséquence : le Host
            # d'origine, donc un éventuel rebinding, n'est visible QUE dans ce
            # journal ; une sonde placée derrière le proxy voit le nom interne.
            # Dans cette variante, un Host inconnu n'arrive jamais ici : il est
            # refusé par le bloc par défaut ci-dessus.
            proxy_http_version 1.1;
            proxy_set_header Connection "";
            # Flux SSE (réponses longues) : pas de mise en tampon.
            proxy_buffering off;
        }
    }
}
```

Ce qui compte dans cette configuration :

- `$server_addr` et `$server_port` (ajoutés en M9.0) : adresse de l'écouteur du
  proxy, journalisée pour qu'une requête refusée sans être transmise (pas de
  serveur en amont) reste attribuable et détectée.
- nginx choisit le bloc serveur d'après l'en-tête Host ; le SNI ne sert qu'à
  choisir le certificat. Un Host inconnu tombe donc dans le bloc par défaut,
  même si le client a présenté un SNI valide (cas testé : SNI `mcp-2026.lab`,
  Host `evil.attacker.example`, réponse 421).
- Le journal (`access_log`, déclaré au niveau `http`) couvre les deux blocs.

Bonnes pratiques :

- **Ne jamais journaliser `$http_authorization` ni le corps.** Le `map` ci-dessus
  ne laisse sortir qu'un booléen. Vérifié dans le labo : le jeton envoyé par
  deux scénarios n'apparaît nulle part dans le journal.
- Le journal contient des adresses et des noms d'hôte : en restreindre l'accès
  et le faire tourner (`logrotate`) comme tout journal de sécurité.
- Déclarer le NOM PUBLIC du service dans la politique (`noms_dns`), sinon
  REBINDING_DNS se lève sur le nom légitime.

## Analyse du journal

```bash
python3 analyzer/proxy_parser.py /var/log/nginx/mcp_access.log \
        -p policy/mcp_autorises.yml -l alertes_proxy.jsonl
```

Les alertes ont le même format que celles des autres sondes : elles alimentent
les mêmes règles Sigma, le graphe Neo4j et le tableau de bord. `origine` vaut
`proxy-nginx` par défaut (`--origine proxy-envoy` pour un journal Envoy). Le serveur identifié est celui EN AMONT (`upstream_addr`), c'est
lui que décrit la politique.

## Configuration Envoy (TESTÉE dans le labo, Envoy 1.34.1, M9.0d)

Extrait EXACT de `proxy/envoy/envoy-durci.yaml`, rejoué au même banc que nginx
(`PROXY=envoy PROXY_CONF=proxy/envoy/envoy-durci.yaml bash scripts/banc_proxy.sh`)
avec l'image `envoyproxy/envoy:v1.34.1`. Avec le parseur corrigé, le tableau de
correspondance est IDENTIQUE à celui de nginx durci (docs/EVALUATION.md,
section M9.0d). La variante permissive (`proxy/envoy/envoy.yaml`) ne diffère que
par l'absence du refus des Host inconnus.

```yaml
static_resources:
  listeners:
  - name: mcp_tls
    address:
      socket_address: { address: 0.0.0.0, port_value: 443 }
    # Lit le SNI de la poignée de main TLS : sans ce filtre d'écoute,
    # %REQUESTED_SERVER_NAME% reste vide (constaté au banc M9.0, score A).
    listener_filters:
    - name: envoy.filters.listener.tls_inspector
      typed_config:
        "@type": type.googleapis.com/envoy.extensions.filters.listener.tls_inspector.v3.TlsInspector
    filter_chains:
    - transport_socket:
        name: envoy.transport_sockets.tls
        typed_config:
          "@type": type.googleapis.com/envoy.extensions.transport_sockets.tls.v3.DownstreamTlsContext
          common_tls_context:
            tls_certificates:
            - certificate_chain: { filename: /etc/envoy/certs/lab.crt }
              private_key: { filename: /etc/envoy/certs/lab.key }
      filters:
      - name: envoy.filters.network.http_connection_manager
        typed_config:
          "@type": type.googleapis.com/envoy.extensions.filters.network.http_connection_manager.v3.HttpConnectionManager
          stat_prefix: mcp
          access_log:
          - name: envoy.access_loggers.file
            typed_config:
              "@type": type.googleapis.com/envoy.extensions.access_loggers.file.v3.FileAccessLog
              path: /var/log/envoy/mcp_access.log
              log_format:
                json_format:
                  ts: "%START_TIME(%s.%3f)%"
                  client_ip: "%DOWNSTREAM_REMOTE_ADDRESS_WITHOUT_PORT%"
                  client_port: "%DOWNSTREAM_REMOTE_PORT%"
                  # Écouteur du proxy : repli quand la requête n'est pas
                  # transmise (Host inconnu refusé), voir proxy_parser.py.
                  server_addr: "%DOWNSTREAM_LOCAL_ADDRESS_WITHOUT_PORT%"
                  server_port: "%DOWNSTREAM_LOCAL_PORT%"
                  sni: "%REQUESTED_SERVER_NAME%"
                  tls: "%DOWNSTREAM_TLS_VERSION%"
                  # Host REÇU du client, recopié par le filtre header_mutation
                  # ci-dessous AVANT la réécriture. %REQ(:AUTHORITY)% donnerait le
                  # Host DÉJÀ RÉÉCRIT (le routeur modifie les en-têtes en place) :
                  # le rebinding serait effacé du journal (constaté, score A).
                  host: "%REQ(X-MCP-SENTINEL-HOST-ORIGINE)%"
                  method: "%REQ(:METHOD)%"
                  uri: "%REQ(:PATH)%"
                  status: "%RESPONSE_CODE%"
                  upstream_addr: "%UPSTREAM_HOST%"
                  # PRÉSENCE seulement (booléen calculé par CEL), JAMAIS
                  # %REQ(AUTHORIZATION)%, qui journaliserait la valeur du jeton.
                  # Mêmes en-têtes que mcp_common.AUTH_HEADERS.
                  auth_present: "%CEL('authorization' in request.headers || 'x-api-key' in request.headers || 'x-auth-token' in request.headers || 'x-mcp-token' in request.headers)%"
                  mcp_method_header: "%REQ(MCP-METHOD)%"
                  mcp_name_header: "%REQ(MCP-NAME)%"
                  mcp_protocol_version: "%REQ(MCP-PROTOCOL-VERSION)%"
          route_config:
            virtual_hosts:
            - name: mcp
              domains: ["mcp-2026.lab", "mcp-2026.lab:443"]
              routes:
              - match: { prefix: "/" }
                route:
                  cluster: mcp_2026
                  # Le serveur n'accepte que ses noms internes : comme nginx,
                  # on réécrit le Host (Envoy le TRANSMET tel quel par défaut).
                  host_rewrite_literal: "sentinel-target-mcp-2026:6400"
                  timeout: 0s
            # Tout autre Host : refus direct, sans contacter le serveur.
            - name: host_inconnu
              domains: ["*"]
              routes:
              - match: { prefix: "/" }
                direct_response: { status: 421 }
          http_filters:
          # Recopie le Host reçu dans un en-tête interne, en ÉCRASANT toute
          # valeur envoyée par le client (sinon un attaquant pourrait forger
          # ce que le journal croit être le Host d'origine). Effet de bord :
          # l'en-tête est aussi transmis au serveur (sans secret).
          - name: envoy.filters.http.header_mutation
            typed_config:
              "@type": type.googleapis.com/envoy.extensions.filters.http.header_mutation.v3.HeaderMutation
              mutations:
                request_mutations:
                - append:
                    header: { key: x-mcp-sentinel-host-origine, value: "%REQ(:AUTHORITY)%" }
                    append_action: OVERWRITE_IF_EXISTS_OR_ADD
          - name: envoy.filters.http.router
            typed_config:
              "@type": type.googleapis.com/envoy.extensions.filters.http.router.v3.Router
  clusters:
  - name: mcp_2026
    type: STRICT_DNS
    dns_lookup_family: V4_ONLY
    load_assignment:
      cluster_name: mcp_2026
      endpoints:
      - lb_endpoints:
        - endpoint:
            address:
              socket_address: { address: sentinel-target-mcp-2026, port_value: 6400 }
```

Trois pièges trouvés en TESTANT (le premier exemple publié, non testé, tombait
dans les deux premiers) :

- **Le Host journalisé est celui APRÈS réécriture.** Envoy modifie les
  en-têtes en place ; avec `host_rewrite_literal`, `%REQ(:AUTHORITY)%` donne le
  nom interne et un Host usurpé (rebinding) disparaît du journal SANS AUCUN
  SIGNE. D'où le filtre `header_mutation`, avant le routeur, qui recopie le Host
  reçu en écrasant toute valeur fournie par le client (vérifié avec un en-tête
  forgé dans les deux sens).
- **SNI vide** sans le filtre d'écoute `tls_inspector`.
- **Types du journal** : ports et codes en nombres, en-tête absent à `null`,
  `auth_present` en CHAÎNE `"true"`/`"false"` (sortie de `%CEL(...)%`).
  `proxy_parser.py` accepte ces formes depuis M9.0d.

Ne JAMAIS remplacer l'expression CEL par `%REQ(AUTHORIZATION)%`, qui
journaliserait la valeur du jeton. Vérifié : aucun jeton dans les journaux du
banc. Analyse : `proxy_parser.py <journal> --origine proxy-envoy`.

Remarque : `envoy --mode validate` plante sur cette version même avec cette
configuration, qui démarre et fonctionne normalement ; valider par un démarrage
réel.

## Limites

- Ne vaut que derrière un point de terminaison TLS que l'on contrôle.
- Essentiellement pour l'époque 2026-07-28 : la méthode de l'époque héritée est
  invisible.
- `Mcp-Name` et `Mcp-Method` sont DÉCLARATIFS : un client malveillant peut
  mentir, et seul le corps fait foi. Le proxy n'est pas une protection contre la
  désynchronisation ; un serveur conforme, lui, la refuse.
- Configurations testées : nginx 1.27.3 et Envoy 1.34.1, chacune en version
  permissive et durcie, un seul serveur, 8 scénarios, un essai par configuration.
