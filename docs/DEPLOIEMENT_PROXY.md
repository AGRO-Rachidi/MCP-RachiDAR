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
  l'a vu. En production, c'est au proxy de refuser un Host inconnu (voir la
  configuration ci-dessous).

## Configuration nginx (testée dans le labo, nginx 1.27.3)

Configuration du labo : `proxy/nginx/nginx.conf`. Pour la production, les points
qui comptent :

```nginx
http {
    # Présence d'un en-tête d'authentification, SANS sa valeur. Mêmes en-têtes
    # que mcp_common.AUTH_HEADERS.
    map "$http_authorization$http_x_api_key$http_x_auth_token$http_x_mcp_token"
        $mcp_auth_present {
        ""      "false";
        default "true";
    }

    log_format mcp_json escape=json
        '{"ts":$msec,'
        '"client_ip":"$remote_addr","client_port":"$remote_port",'
        '"sni":"$ssl_server_name","tls":"$ssl_protocol",'
        '"host":"$host","method":"$request_method","uri":"$request_uri",'
        '"status":"$status","upstream_addr":"$upstream_addr",'
        '"upstream_status":"$upstream_status",'
        '"auth_present":$mcp_auth_present,'
        '"mcp_method_header":"$http_mcp_method",'
        '"mcp_name_header":"$http_mcp_name",'
        '"mcp_protocol_version":"$http_mcp_protocol_version",'
        '"request_length":"$request_length"}';

    # Serveur par défaut : refuse tout Host inconnu AVANT le serveur MCP. C'est
    # ce qui remplace la protection anti-rebinding du serveur quand le proxy
    # réécrit le Host. (Non activé dans le banc du labo, volontairement
    # permissif pour observer la détection.)
    server {
        listen 443 ssl default_server;
        ssl_certificate     /etc/nginx/certs/defaut.crt;
        ssl_certificate_key /etc/nginx/certs/defaut.key;
        access_log /var/log/nginx/mcp_access.log mcp_json;
        return 421;
    }

    server {
        listen 443 ssl;
        server_name mcp.exemple.invalid;          # nom public du service
        ssl_certificate     /etc/nginx/certs/mcp.crt;
        ssl_certificate_key /etc/nginx/certs/mcp.key;
        access_log /var/log/nginx/mcp_access.log mcp_json;

        location /mcp {
            proxy_pass http://serveur-mcp-interne:6400;
            proxy_http_version 1.1;
            proxy_set_header Connection "";
            proxy_buffering off;                  # flux SSE
        }
    }
}
```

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
`proxy-nginx`. Le serveur identifié est celui EN AMONT (`upstream_addr`), c'est
lui que décrit la politique.

## Exemple Envoy (NON testé dans le labo)

Seul nginx a été mesuré. L'exemple Envoy ci-dessous transpose la même idée et
repose sur la documentation officielle des formats de journal
(https://www.envoyproxy.io/docs/envoy/latest/configuration/advanced/substitution_formatter),
qui documente `%REQ(...)%` et `%CEL(...)%`. **Point à vérifier sur votre version
d'Envoy** : la page ne documente pas de moyen direct de journaliser la seule
présence d'un en-tête ; l'expression ci-dessous utilise l'opérateur `in` standard
du langage CEL. Ne JAMAIS utiliser `%REQ(AUTHORIZATION)%`, qui journaliserait la
valeur du jeton. Si la vérification échoue, retirer ce champ plutôt que de
journaliser la valeur.

```yaml
access_log:
- name: envoy.access_loggers.file
  typed_config:
    "@type": type.googleapis.com/envoy.extensions.access_loggers.file.v3.FileAccessLog
    path: /var/log/envoy/mcp_access.log
    log_format:
      json_format:
        ts: "%START_TIME(%s.%3f)%"
        client_ip: "%DOWNSTREAM_REMOTE_ADDRESS_WITHOUT_PORT%"
        host: "%REQ(:AUTHORITY)%"
        method: "%REQ(:METHOD)%"
        uri: "%REQ(:PATH)%"
        status: "%RESPONSE_CODE%"
        upstream_addr: "%UPSTREAM_HOST%"
        auth_present: "%CEL('authorization' in request.headers)%"
        mcp_method_header: "%REQ(MCP-METHOD)%"
        mcp_name_header: "%REQ(MCP-NAME)%"
        mcp_protocol_version: "%REQ(MCP-PROTOCOL-VERSION)%"
```

Différences avec nginx à prévoir dans `proxy_parser.py` si l'on déploie Envoy :
un en-tête absent y vaut `"-"` (et non une chaîne vide), le port client n'est pas
séparé, et `auth_present` peut sortir en texte. Ces adaptations n'ont pas été
écrites ni testées.

## Limites

- Ne vaut que derrière un point de terminaison TLS que l'on contrôle.
- Essentiellement pour l'époque 2026-07-28 : la méthode de l'époque héritée est
  invisible.
- `Mcp-Name` et `Mcp-Method` sont DÉCLARATIFS : un client malveillant peut
  mentir, et seul le corps fait foi. Le proxy n'est pas une protection contre la
  désynchronisation ; un serveur conforme, lui, la refuse.
- Une seule configuration testée (nginx 1.27.3, un serveur, 8 scénarios).
