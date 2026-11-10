## Cibles : vue passive puis classe active

| Cible | Rôle | Vue de la sonde PASSIVE | Classe ACTIVE | Preuve ou motif | Requêtes envoyées |
|---|---|---|---|---|---|
| 172.20.10.41:6499 | port fermé | rien | **INJOIGNABLE** | ConnectionRefusedError | 1 |
| 172.20.10.99:6400 | adresse absente | rien | **INJOIGNABLE** | TimeoutError | 1 |
| 192.0.2.10:443 | HORS PLAGE (TEST-NET-1) | rien | **REFUSE_HORS_PLAGE** |  | 0 |
| 172.20.10.50:8080 | service HTTP non MCP | HTTP GET / (aucune alerte MCP) | **NON_MCP** | aucune preuve MCP (codes 501, 501) | 2 |
| 172.20.10.43:6402 | MCP HTTPS protégé (SDK officiel) | TLS seulement (nom sentinel-target-mcp-2026-protege) | **MCP_PROTEGE** | 401 Bearer, métadonnées /.well-known/oauth-protected-resource/mcp, resource https://sentinel-target-mcp-2026-protege:6402/mcp, serveurs d'autorisation ['https://auth.lab.invalid'], resource concorde avec l'URL sondée : oui | 2 |
| 172.20.10.41:6400 | MCP en clair (SDK officiel) | AUTH_ABSENTE, INVENTAIRE_OUTILS_EXPOSE | **MCP_CONFIRME** | server/discover, versions ['2026-07-28'], Host « sentinel-target-mcp-2026 » après 421 | 2 |

## Balayages périodiques (un cycle, plage 172.20.10.40/29, ports 6400 à 6402)

Avec les noms déclarés dans la politique : 18 couples (adresse, port), 29 requêtes, 51 s du premier au dernier envoi. Classes : {'MCP_CONFIRME': 1, 'INJOIGNABLE': 16, 'MCP_PROTEGE': 1}.

| Cible | Classe | Preuve ou motif |
|---|---|---|
| 172.20.10.41:6400 | **MCP_CONFIRME** | server/discover (Host « sentinel-target-mcp-2026 ») |
| 172.20.10.43:6402 | **MCP_PROTEGE** | 401/403 Bearer + métadonnées RFC 9728 (exigées par la spécification MCP, mais pas propres à MCP) |

Sans aucun nom connu : 18 couples (adresse, port), 29 requêtes, 50 s du premier au dernier envoi. Classes : {'INDETERMINE': 1, 'INJOIGNABLE': 16, 'MCP_PROTEGE': 1}.

| Cible | Classe | Preuve ou motif |
|---|---|---|
| 172.20.10.41:6400 | **INDETERMINE** | 421 Invalid Host : protection anti-rebinding probable, aucun nom connu accepté |
| 172.20.10.43:6402 | **MCP_PROTEGE** | 401/403 Bearer + métadonnées RFC 9728 (exigées par la spécification MCP, mais pas propres à MCP) |

## Garde-fous vérifiés

- Requêtes envoyées : 66 ; refusées par un garde-fou : 1.
- Méthodes envoyées : {'server/discover': 62, 'initialize': 1, 'GET': 3} (jamais tools/call).
- Requêtes en clair de la sonde vues par Zeek : 9, dont 0 avec un en-tête d'authentification (les requêtes TLS ne sont pas lisibles ; le code n'en ajoute jamais).
- Écart minimal entre deux envois : 1.000 s (intervalle configuré : 1 s).
- Requêtes au plus vers une même cible dans un passage : 2.
- Paquets échangés avec 192.0.2.10 (hors plage) dans la capture de la sonde : 0 sur 344.

## Sonde passive sur le trafic de la sonde active

| Politique | Alertes passives sur le trafic de NOTRE sonde | Requêtes écartées |
|---|---|---|
| A : aucun filtre | 12 : {'AUTH_ABSENTE': 9, 'HOTES_MULTIPLES': 1, 'SERVEUR_NON_DECLARE': 2} | 0 |
| adresse déclarée, sans journal (rien n'est écarté) | 12 : {'AUTH_ABSENTE': 9, 'HOTES_MULTIPLES': 1, 'SERVEUR_NON_DECLARE': 2} | 0 |
| B : adresse + journal corrélé (port source, cible, instant) | 0 : aucune | 9 |
