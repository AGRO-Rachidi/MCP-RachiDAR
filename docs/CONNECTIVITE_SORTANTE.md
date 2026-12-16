# Connectivité sortante des serveurs MCP (M4.9)

## Pourquoi

Un serveur MCP agit souvent comme intermédiaire de confiance (deputy) : il
relaie des requêtes vers une base, une API, un service interne, avec SES
identifiants. Deux risques :

- exfiltration : un serveur compromis envoie des données vers une destination
  contrôlée par l'attaquant ;
- confused deputy détourné : le serveur contacte un service qu'il ne devrait
  pas, à la demande d'un appelant non autorisé.

Le guide NSA (mai 2026, page 14) range la « connectivité Internet non
régulée » parmi les quatre catégories à rechercher sur le réseau local.

## Règle

La politique déclare, par serveur, ses destinations légitimes :

```yaml
serveurs:
  - nom: pinot
    ip: 172.20.10.31
    port: 8080
    sorties_autorisees:
      - { ip: 172.20.10.32, port: 9000 }   # backend déclaré
```

Toute connexion TCP INITIÉE par l'IP d'un serveur MCP connu (détecté dans le
trafic MCP, ou déclaré) vers une destination absente de `sorties_autorisees`
lève `CONNECTIVITE_SORTANTE_NON_DECLAREE` (sévérité haute). Un serveur non
déclaré n'a aucune sortie autorisée : toutes ses sorties sont signalées.

« Initiée par » : le paquet SYN (sans ACK) part du serveur (sonde PCAP) ou
`id.orig_h` vaut l'IP du serveur (conn.log Zeek).

## Cas réel du labo

Capture `pinot.pcap` : le serveur mcp-pinot (confused deputy, CVE-2026-49257)
ouvre des connexions sortantes vers le faux serveur Pinot. Mesuré :

| Politique | Alerte |
|-----------|--------|
| backend fake-pinot déclaré dans `sorties_autorisees` | aucune |
| backend non déclaré | CONNECTIVITE_SORTANTE_NON_DECLAREE (serveur -> backend) |

Résultat identique pour la sonde PCAP (SYN) et pour Zeek (conn.log).

## Sondes et couverture

- Sonde PCAP : initiateur par le SYN, lu pendant la lecture en flux.
- Zeek : via le `conn.log` voisin du `http.log` (champ `id.orig_h`). Sans
  conn.log, la règle est inactive côté Zeek.
- Neo4j : relation `(MCPServer)-[:CONTACTE]->(Destination)` avec un marqueur
  déclaré/non déclaré.

## Ajouts du 2026-12-16 (essai d'évasion L9)

- **UDP** (QUIC, DNS vers l'extérieur) : signalé. Les services ordinaires d'un réseau INTERNE (DNS, DHCP,
  heure, mDNS) ne le sont pas, pour ne pas noyer l'analyste.
- **Connexion TCP ouverte avant la capture** : l'initiateur est deviné (port source 32768 ou plus vers un
  port plus bas). Une machine qui se parle à elle-même est ignorée.
- **Réponse de la destination** : si aucune n'est vue, la sévérité descend à MOYENNE et le texte le dit.

## Limites

- Un tunnel DNS vers le serveur de noms INTERNE n'est pas signalé.
- L'initiateur deviné peut être faux si les deux ports sont élevés ou si le système n'utilise pas la plage
  de ports de Linux.

- Derrière un NAT ou un proxy, l'IP source du flux sortant n'est plus celle
  du serveur : l'attribution est perdue (faux négatif). À dire dans l'article.
- Sans conn.log, Zeek ne voit pas les connexions sans requête HTTP exploitable.
- La destination est jugée sur (IP, port) : un même service derrière plusieurs
  IP doit être entièrement déclaré.
