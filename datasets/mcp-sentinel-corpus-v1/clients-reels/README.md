# clients-reels/ : trafic produit par de VRAIS clients MCP (M7.1)

## Pourquoi ce lot

Le reste du corpus est forgé par nous : des payloads JSON-RPC envoyés par `curl`
vers de vrais serveurs. Un relecteur peut objecter que les sondes détectent
alors *notre* trafic, pas ce qu'une vraie bibliothèque cliente émet sur le fil
(en-têtes, négociation de contenu, flux SSE, gestion de session). Ce lot lève
l'objection : les mêmes cibles sont pilotées par les **SDK officiels**, et l'on
mesure les deux sondes sur la session réelle qui en résulte.

## Clients réels utilisés (versions figées)

- **TypeScript** : `@modelcontextprotocol/sdk` 1.23.0 (pilote
  `scripts/client-reel-ts/client.mjs`, exécuté dans `node:22.20.0-bookworm-slim`).
- **Python** : `mcp` 2.3.0 (pilote `scripts/client-reel-py/client.py`, exécuté
  dans `python:3.12.11-slim`). Ce pilote utilise `ClientSession.initialize()`,
  dont le handshake est plafonné à `LATEST_HANDSHAKE_VERSION` (2025-11-25 dans
  ce SDK), il négocie donc une version héritée.
- **Python, révision moderne 2026-07-28** : même SDK `mcp` 2.3.0, mais par l'API
  haut niveau `mcp.Client(url, mode="auto")` (pilote
  `scripts/client-reel-py/client_moderne.py`). Ce mode sonde d'abord
  `server/discover` et adopte la révision 2026-07-28 face à un serveur qui la
  parle. Version négociée vérifiée : `2026-07-28` (marqueurs `server/discover`
  et `_meta io.modelcontextprotocol/protocolVersion` présents dans la capture).

Chaque client fait une session MCP complète et légitime : `initialize`,
`notifications/initialized`, `tools/list`, puis `tools/call` sur un outil
exposé. Reproduction :

```
bash scripts/capturer_clients_reels.sh target-dnsrebind-vuln \
     sentinel-target-dnsrebind-vuln 6300 echo message \
     datasets/mcp-sentinel-corpus-v1/clients-reels/dnsrebind-vuln.pcap
```

## Captures

| Fichier | Client | Serveur réel |
|---------|--------|--------------|
| `dnsrebind-vuln.pcap` | TS SDK 1.23.0 | cible dnsrebind vulnérable (SDK TS 1.23.0, express) |
| `pinot-vuln.pcap` | TS SDK 1.23.0 | mcp-pinot-server 3.0.1 (Python, 15 outils) |
| `dnsrebind-vuln-python.pcap` | Python mcp 2.3.0 (handshake) | cible dnsrebind vulnérable (SDK TS 1.23.0) |
| `mcp-2026-07-28-python.pcap` | Python mcp 2.3.0 (`mcp.Client`, révision 2026-07-28) | target-mcp-2026 (Python mcp 2.3.0) |

Note : la cible pinot s'annonce `McpServer(version="4.0.3")` dans son code, mais
le paquet PyPI installé est bien `mcp-pinot-server==3.0.1` (version vulnérable,
épinglée dans `targets/mcp-pinot-vuln/Dockerfile`).

## Résultats (code de détection GELÉ, tag v0.9.1-gel-article = score A)

Comptes d'alertes dans `resultats.csv`. Lecture d'ensemble :

- Un vrai client officiel face à un serveur vulnérable déclenche bien, à partir
  de son seul trafic réel, **AUTH_ABSENTE** (session non authentifiée),
  **INVENTAIRE_OUTILS_EXPOSE** (`tools/list` exposé) et, une fois la politique
  chargée, **VERSION_PROTOCOLE_OBSOLETE** (le SDK négocie une version héritée).
  Le résultat est stable sur deux implémentations clientes (TS, Python) et deux
  stacks serveur (express/TS, Python/pinot).
- **Révision 2026-07-28 en trafic réel (mission 7-bis).** Le client moderne
  Python déclenche AUTH_ABSENTE et INVENTAIRE_OUTILS_EXPOSE, et, politique
  chargée, AUCUNE alerte VERSION_PROTOCOLE_OBSOLETE : c'est juste, 2026-07-28 est
  la révision courante. PCAP et Zeek donnent exactement les mêmes comptes.
- Sans politique, le vrai client adresse le serveur par son **nom DNS interne**,
  ce qui réveille le faux positif **REBINDING_DNS** déjà documenté (scénario
  L08). La politique déclarative le neutralise (l'hôte interne est déclaré) :
  REBINDING_DNS disparaît avec la politique. C'est le comportement attendu et
  la raison d'être de la couche gouvernance.

## Limites honnêtes

- **Flux d'attaque non rejoués par un vrai client.** Un client légitime n'émet
  pas de Host usurpé (rebinding) ni de désynchronisation en-tête/corps : ce
  sont par nature des requêtes trafiquées. De plus, le `fetch` de Node (undici)
  interdit de réécrire l'en-tête `Host`. Les flux d'attaque restent donc forgés
  (captures principales du corpus) ; ce lot couvre les flux légitimes-mais-
  vulnérables qu'un vrai client produit réellement.
- **Révision 2026-07-28 : correction d'une erreur de la mission 7.** La version
  M7.1 de ce document affirmait qu'aucun SDK publié ne négociait 2026-07-28.
  C'était faux : ce constat (M5.5) ne vaut que pour le SDK TypeScript 2.4.0. [RECTIFIÉ le 2026-12-11 : faux aussi pour TypeScript, voir docs/CONFORMITE.md.] Le
  SDK Python 2.3.0 la négocie, mais seulement par l'API haut niveau
  `mcp.Client` (mode `auto`), pas par `ClientSession.initialize()`. La capture
  `mcp-2026-07-28-python.pcap` est du vrai trafic 2026-07-28. Les scénarios 2026
  d'ATTAQUE (désynchronisation) restent forgés, pour la même raison que les
  autres flux d'attaque.
- **MCP Inspector CLI non applicable à cette version.** Le CLI de
  `@modelcontextprotocol/inspector` 0.14.1 ne gère que les transports `stdio` et
  l'ancien HTTP+SSE, pas Streamable HTTP ; il ne peut donc pas piloter nos
  cibles (POST `/mcp`) en ligne de commande. Les deux SDK officiels suffisent à
  établir le résultat. Détail dans `docs/EVALUATION.md`, partie 4.
- **Léger écart de comptage entre sondes (client TS).** Le SDK TypeScript ouvre
  un flux SSE par une requête `GET` séparée que Zeek compte comme une requête
  HTTP de plus (5 au lieu de 4) ; la sonde PCAP ne la compte pas comme requête
  MCP. Le client Python ne produit pas cet écart (PCAP = Zeek). Les familles
  d'alertes sont identiques dans tous les cas.
