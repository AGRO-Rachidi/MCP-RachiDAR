# MCP-RachiDAR

[![DOI](https://zenodo.org/badge/DOI/10.5281/zenodo.25451804.svg)](https://doi.org/10.5281/zenodo.25451804)

English: [README.md](README.md) · Pour UTILISER l'outil : [Guide utilisateur](docs/GUIDE_UTILISATEUR.md)

Ce document décrit le projet de recherche en détail. Pour essayer l'outil, aucune commande à retenir :
`./mcp-rachidar icone` pose une icône, et tout le reste se fait par boutons dans la page.

Détection réseau des serveurs MCP vulnérables pour analystes SOC

---

## Le problème qu'on a essayé de résoudre

Depuis fin 2024, les agents IA (Claude, ChatGPT, Gemini...) ne travaillent plus seuls. Ils se connectent aux outils et données internes des entreprises via un protocole standardisé appelé **MCP** (Model Context Protocol), inventé par Anthropic. Concrètement, chaque entreprise déploie un "serveur MCP" qui sert de pont entre ses systèmes internes et les agents IA qui en ont besoin.

Ce pont, quand il est mal configuré, devient une porte d'entrée pour les attaquants. Des chercheurs ont documenté les failles en question dès 2025 : absence d'authentification, rebinding DNS, confused deputy... Leurs travaux sont sérieux. Mais ils ont tous raisonné du même angle : celui du développeur qui lit le code source du serveur.

L'analyste SOC, lui, n'a pas ce code. Il surveille le réseau, lit des logs, gère des alertes. Aucun outil ne lui permettait de détecter, simplement en observant le trafic réseau, qu'un serveur MCP non authentifié tourne quelque part sur son périmètre.

MCP-RachiDAR est une première réponse à ce manque. Ce n'est pas un produit fini. C'est une preuve de concept reproductible, construite pour montrer que la détection réseau des serveurs MCP vulnérables est réalisable avec des outils open source, même sur une machine aux ressources limitées.

---

## Comment le système fonctionne

Le système est organisé en cinq couches qui s'enchaînent :

**Couche 1 : Découverte**, identification des flux HTTP/SSE sur le réseau, en mode passif (écoute) ou actif (sondage périodique).

**Couche 2 : Empreinte protocolaire**, le trafic MCP a une signature reconnaissable : des messages JSON-RPC 2.0 avec des méthodes spécifiques (`initialize`, `tools/list`, `tools/call`...) et, depuis la révision 2026-07-28, des en-têtes `Mcp-Method`, `Mcp-Name` et `MCP-Protocol-Version`. Deux sondes passives reconnaissent les deux époques du protocole : un analyseur de captures (PCAP, avec réassemblage TCP) et un paquet Zeek.

**Couche 3 : Détection**, des règles au format Sigma décrivent les patterns dangereux (absence d'en-tête Authorization, incohérence de l'en-tête Host, exposition non authentifiée de la liste d'outils, désynchronisation entre en-têtes et corps, connectivité sortante non déclarée, usurpation d'identité d'hôte). Chaque alerte porte un résultat (requête acceptée, rejetée ou sans réponse observée) qui module sa sévérité. Depuis M9.7, ces événements bruts sont regroupés en CONSTATS : un par (serveur, problème) pour une faiblesse confirmée, une alerte rattachée au poste client pour une tentative refusée, rien pour le comportement normal du protocole (docs/SEVERITE.md). Les règles Sigma portent sur ces constats et sont converties en requêtes Lucene pour Wazuh.

**Couche 4 : Inventaire**, les serveurs MCP détectés et leurs relations (quel agent parle à quel serveur, quels outils sont exposés) sont stockés dans un graphe Neo4j. Cela répond aux questions de gouvernance : où sont mes serveurs MCP, qui les expose, quels outils sont accessibles, depuis quand et pour combien de temps (durée de vie) ? Une politique déclarative (`policy/mcp_autorises.yml`) signale les serveurs non déclarés, les outils non autorisés, les versions obsolètes du protocole et les connexions sortantes vers des destinations non prévues.

**Couche 5 : Restitution**, un tableau de bord web affiche l'inventaire, les alertes Wazuh et les métriques de fiabilité de la détection.

---

## Vulnérabilités reproduites

Le labo reproduit trois classes d'attaques documentées dans la littérature récente :

**CVE-2025-49596** (CVSS 4.0 : 9.4, source GitHub) : MCP Inspector, l'outil officiel de débogage d'Anthropic, acceptait n'importe quelle requête sans vérification d'identité dans ses versions antérieures à 0.14.1. La preuve est simple : la version vulnérable répond `200 OK` à une requête sans jeton, la version corrigée répond `401 Unauthorized` avant même de traiter quoi que ce soit.

**CVE-2025-66414** (CVSS 3.1 : 8.1, source NVD) : le SDK MCP officiel en TypeScript (versions < 1.24.0) ne vérifiait pas l'en-tête `Host` des requêtes entrantes. Un site web malveillant peut exploiter cette faille pour faire parler le navigateur d'une victime à son serveur MCP local, sans que le serveur ne réalise que la requête vient d'ailleurs.

**CVE-2026-49257** (CVSS 3.1 : 10.0, source GitHub) : le serveur MCP `mcp-pinot` (versions <= 3.0.1) expose sans authentification la totalité de ses outils d'accès à une base de données Apache Pinot. Comme il dispose de ses propres identifiants d'administrateur, n'importe qui sur le réseau peut lui demander d'exécuter du SQL arbitraire en son nom. C'est ce qu'on appelle un "confused deputy" : le serveur utilise son autorité de confiance au profit d'un appelant qui ne devrait pas en bénéficier.

Vérifier les trois d'une seule commande (Docker nécessaire ; les cibles sont arrêtées à la fin) :
`bash scripts/reproduire_cve.sh`. Résultat attendu : six vérifications « OK ».

---

## Structure du dépôt

```
MCP-RachiDAR/
│
├── analyzer/
│   ├── mcp_common.py           # Source unique : règles, époques du protocole,
│   │                           # désynchronisation, réassemblage TCP/HTTP
│   ├── mcp_fingerprint.py      # Sonde PCAP (sécurité + graphe agents/outils)
│   ├── zeek_parser.py          # Sonde Zeek (http.log, dossiers d'archives)
│   ├── proxy_parser.py         # Sonde « journal de proxy inverse » (TLS terminé, M8.2)
│   ├── sonde_active.py         # Sonde ACTIVE de confirmation, lecture seule,
│   │                           # désactivée par défaut (M9.1)
│   ├── registre_mcp.py         # Usage de serveurs MCP publics : SNI/DNS contre
│   │                           # le registre officiel (M9.2)
│   ├── osquery_parser.py       # Inventaire des postes (osquery) vers le graphe (M9.3)
│   ├── fusion.py               # Fusion des vues : un serveur, ses sources (M9.5)
│   ├── politique.py            # Politique déclarative (gouvernance)
│   ├── neo4j_peupler.py        # Peuplement du graphe Neo4j (couche 4)
│   ├── tls_metadata.py         # Métadonnées TLS (SNI + JA3), couverture HTTPS
│   └── rachidar_live.py        # Capture + analyse en continu (tcpdump rotatif)
│
├── zeek-mcp-rachidar/          # Paquet Zeek (zkg) : champs MCP dans http.log
├── proxy/nginx/nginx.conf      # Proxy inverse TLS du labo, journal MCP minimal (M8.2)
├── policy/mcp_autorises.yml    # Exemple de politique : serveurs, outils, versions
├── datasets/mcp-rachidar-corpus-v1/  # Jeu de données public (CC BY 4.0)
│
├── targets/
│   ├── mcp-inspector-vuln/     # CVE-2025-49596 : Inspector 0.13.0 (vulnérable)
│   ├── mcp-inspector-patched/  # Témoin : Inspector 0.14.1 (corrigé)
│   ├── mcp-dnsrebind-vuln/     # CVE-2025-66414 : SDK MCP 1.23.0 (vulnérable)
│   ├── mcp-dnsrebind-patched/  # Témoin : SDK 1.24.0 + protection active (403)
│   ├── mcp-pinot-vuln/         # CVE-2026-49257 : mcp-pinot 3.0.1
│   ├── fake-pinot/             # Faux serveur Pinot pour prouver le confused deputy
│   ├── mcp-2026/               # Révision 2026-07-28 : SDK officiel Python mcp 2.3.0
│   ├── mcp-2026-nonconforme/   # Cible minimale qui ignore les en-têtes Mcp-*
│   ├── mcp-2026-protege/       # SDK officiel en HTTPS, OAuth exigé (M9.1)
│   └── poste-simule/           # Poste jetable : osquery + vrais serveurs MCP (M9.3)
│
├── rules/sigma/                # Règles Sigma (14, sur les constats depuis M9.7) ; rules/wazuh/ : requêtes Lucene
├── scripts/                    # Capture sans sudo, génération de trafic réel,
│                               # journaux Zeek, comparaison attendu/obtenu, corpus
├── tests/                      # pytest + fixtures réelles étiquetées
├── docs/                       # Références, Zeek, désynchronisation, MITRE,
│                               # état de l'art, proposition d'évaluation, journal
└── docker-compose.yml          # Orchestration du labo (ports liés à 127.0.0.1)
```

---

## Prérequis

- Ubuntu 22.04 ou 24.04 (testé sur 7,2 Go de RAM et 4 cœurs)
- Docker et Docker Compose (aucun `sudo` nécessaire si l'utilisateur est
  dans le groupe `docker`)
- Python 3.12 (version testée par la CI) ; installation SÛRE de l'outil, versions et
  empreintes SHA-256 vérifiées (M10.5) : `pip install --require-hashes -r requirements.lock`
  (scapy, neo4j, flask, docker, PyYAML). Pour les tests et le développement :
  `pip install --require-hashes -r requirements-ci.lock`. Inventaire des composants
  (SBOM CycloneDX) : `sbom/` ; procédure : `docs/CHAINE_APPROVISIONNEMENT.md`

Images Docker utilisées, toutes à version figée : `node:22.20.0-bookworm-slim`,
`python:3.12.11-slim`, `neo4j:5.26.31-community`, `zeek/zeek:9.0.0`,
`alpine:3.20.3` (capture), `curlimages/curl:8.10.1` (client).

Wazuh (optionnel pour la couche 3) demande au moins 4 Go de RAM libres : ne
pas le faire tourner en même temps que les cibles sur une machine de 8 Go.

---

## Reproduire en 6 commandes

Sans Docker, à partir des captures réelles versionnées :

```bash
git clone https://github.com/AGRO-Rachidi/MCP-RachiDAR.git && cd MCP-RachiDAR
python3 -m venv .venv && . .venv/bin/activate   # environnement isolé du système
pip install --require-hashes -r requirements-ci.lock   # outil + tests, empreintes vérifiées
pytest -q
python3 scripts/evaluer_corpus.py                  # validation sur le corpus public
sigma check rules/sigma/*.yml                      # 0 erreur attendu
```

Chaîne complète (analyse, Neo4j, dashboard) : `bash scripts/run_pipeline.sh`.

## Reproduire le labo (détaillé)

Toute la capture se fait **sans sudo** : un conteneur `tcpdump` épinglé
s'attache à l'espace réseau de la cible (`--network container:<cible>`).

```bash
docker build -t mcp-sentinel-capture:4.99.4 scripts/capture

# Époque héritée, CVE-2025-66414 (cible vulnérable + témoin)
docker compose --profile labo up -d target-dnsrebind-vuln target-dnsrebind-patched
bash scripts/generer_trafic_demo.sh          # -> tests/fixtures/demo-mcp.pcap + étiquettes
docker compose --profile labo stop target-dnsrebind-vuln target-dnsrebind-patched

# Révision 2026-07-28 (SDK officiel conforme + cible non conforme)
docker compose --profile labo up -d target-mcp-2026 target-mcp-2026-nonconforme
bash scripts/generer_trafic_2026.sh
docker compose --profile labo stop target-mcp-2026 target-mcp-2026-nonconforme

# Journaux Zeek réels (avec et sans le paquet zeek-mcp-rachidar)
bash scripts/generer_logs_zeek.sh

# Analyse et comparaison flux par flux à la vérité terrain
python3 analyzer/mcp_fingerprint.py tests/fixtures/demo-mcp.pcap -l alertes.jsonl \
    --politique policy/mcp_autorises.yml
python3 scripts/comparer_attendu_obtenu.py tests/fixtures/demo-mcp.labels.csv \
    alertes.jsonl --politique
```

Le corpus complet se régénère avec `bash datasets/mcp-rachidar-corpus-v1/generer.sh`.

### Neo4j : mot de passe et premier démarrage

Neo4j lit la variable `NEO4J_AUTH` (ici `neo4j/${NEO4J_PASSWORD}`, valeur
prise dans `.env`) **uniquement au premier démarrage, sur un volume de
données vide**. Ensuite, le mot de passe est stocké dans le volume
`neo4j-data` : modifier `.env` ne change plus rien, et un `.env` différent du
mot de passe réel fait échouer la connexion du peupleur et du dashboard.

Procédure de changement (à exécuter par l'administrateur du labo, sans
supprimer le volume) :

```bash
docker compose up -d neo4j
docker exec -it sentinel-neo4j cypher-shell -u neo4j -p 'ANCIEN' -d system \
    "ALTER CURRENT USER SET PASSWORD FROM 'ANCIEN' TO 'NOUVEAU';"
# puis reporter NOUVEAU dans .env (NEO4J_PASSWORD=NOUVEAU), jamais dans le dépôt
```

Depuis M10.3, `NEO4J_PASSWORD` est OBLIGATOIRE (aucune valeur par défaut) et le
conteneur Neo4j tourne durci (non root, lecture seule, sans capacités, interface
web 7474 coupée) : voir `docs/DURCISSEMENT_DEPLOIEMENT.md` et vérifier avec
`python3 scripts/audit_deploiement.py --execution`.

L'image est épinglée sur `5.26.31`, la version qui a initialisé le volume du
labo : démarrer une version plus ancienne sur ces données serait une
rétrogradation, que Neo4j ne garantit pas.

---

## Résultats obtenus (validation fonctionnelle)

Les résultats ci-dessous portent sur du **trafic réel de laboratoire** (vraies
connexions TCP, vrais serveurs MCP, requêtes choisies par nous), étiqueté flux
par flux indépendamment des sondes. Ce sont des résultats de **conformité aux
règles**, pas une mesure de performance sur trafic d'entreprise.

| Sonde | Sans politique | Avec politique |
|-------|----------------|----------------|
| Analyseur PCAP | 48/48 flux | 48/48 flux |
| Zeek + paquet zeek-mcp-rachidar | 48/48 | 48/48 |
| Zeek standard (sans paquet), capture de démonstration | 8/16 | n/a |

Corpus v1.6 (jeu de développement : 4 captures, 48 flux, deux époques du
protocole ; les versions suivantes ajoutent test-aveugle/, negatifs-difficiles/,
clients-reels/ et régénèrent les journaux Zeek, voir `CHANGELOG.md`). Depuis que le
paquet Zeek lit le nom d'outil et la version du corps, les deux sondes
atteignent la même conformité (`docs/ZEEK.md`). Contraste vulnérable / témoin
observé sur le fil :

| Scénario | Cible vulnérable | Cible témoin |
|----------|------------------|--------------|
| CVE-2025-66414, Host usurpé | SDK 1.23.0 : `200` | SDK 1.24.0 : `403` |
| CVE-2026-49257, outils sans authentification | mcp-pinot 3.0.1 : 15 outils exposés, SQL relayé vers Pinot | n/a |
| Désynchronisation en-tête / corps (2026-07-28) | cible non conforme : `200` | SDK officiel mcp 2.3.0 : `400`, `-32020 HeaderMismatch` |
| CVE-2025-49596 | Inspector 0.13.0 : `200`/`500` (journal) | Inspector 0.14.1 : `401` (journal) |

Détails : `tests/fixtures/README.md`, `docs/DESYNC.md`,
`datasets/mcp-rachidar-corpus-v1/DATASHEET.md`.

Sur du **trafic tiers réel** antérieur à MCP (échantillon de CTU-Normal-32,
276 420 paquets), la sonde ne lève **aucun faux positif** ; noyés dans ce
fond, les flux MCP du corpus restent détectés à l'identique
(`docs/EVALUATION.md`).

---

## Validation fonctionnelle de la détection

Deux niveaux, tous deux de la validation fonctionnelle (pas de la performance) :

- **Corpus réel de laboratoire** (`datasets/mcp-rachidar-corpus-v1`, v1.6,
  48 flux MCP étiquetés, quatre captures dont le rejeu réel de CVE-2025-49596,
  deux époques du protocole) : voir le tableau ci-dessus, recalculable par
  `python3 scripts/evaluer_corpus.py`.
- **Corpus interne de requêtes fabriquées** (`tests/corpus.py`, 12 requêtes,
  6 malveillantes et 6 bénignes) : exerce `evaluer_requete` sur des cas
  piégeux ; aucun faux positif ni faux négatif sur ce corpus connu.

Une première évaluation sur trafic tiers (faux positifs) est décrite dans
`docs/EVALUATION.md` ; une évaluation de performance plus large reste à faire,
selon le protocole de `docs/PROPOSITION_EVALUATION.md`. L'état de la
reproductibilité (aligné sur les badges d'artefact ACM) est dans
`docs/REPRODUCTIBILITE.md`.

---

## Généralisation et négatifs difficiles (mission 5)

La validation fonctionnelle ci-dessus porte sur le jeu de DÉVELOPPEMENT. La
mission 5 éprouve la GÉNÉRALISATION, pour écarter le risque de circularité.

- **Jeu de test à l'aveugle** (`datasets/.../test-aveugle/`, `docs/EVALUATION.md`
  partie 1) : 10 scénarios rédigés par un agent sans accès à l'implémentation,
  détection GELÉE avant la mesure. Accord brut avec l'analyste : 8/10 ; les deux
  sondes PCAP et Zeek produisent le même ensemble d'alertes ; 6/6 alertes
  d'attaque détectées. Un défaut découvert (version en-tête/corps non vérifiée)
  a été corrigé après le gel, score corrigé publié à part.
- **Négatifs difficiles** (`datasets/.../negatifs-difficiles/`,
  `docs/EVALUATION.md` partie 3) : de vrais logiciels tiers parlant JSON ou
  JSON-RPC 2.0 en clair sans être MCP (geth, rqlite, CouchDB). **Zéro faux
  positif** : la sonde discrimine MCP par ses méthodes, pas par l'enveloppe.
- **Vrais clients MCP** (`datasets/.../clients-reels/`, `docs/EVALUATION.md`
  partie 4) : les mêmes cibles pilotées par les SDK officiels (TypeScript 1.23.0,
  Python 2.3.0) au lieu de requêtes forgées. Un vrai client face à un serveur
  vulnérable déclenche AUTH_ABSENTE, INVENTAIRE et VERSION_PROTOCOLE_OBSOLETE à
  partir de son seul trafic.
- **Comparaison avec d'autres outils** (`docs/COMPARAISON.md`) : sur les mêmes
  captures, Suricata + ET Open (figées) ne lèvent aucune alerte (leurs règles
  MCP visent l'exploit armé d'un produit précis, pas l'exposition générique) ;
  un Zeek sans notre paquet perd toutes les alertes de sémantique MCP ; un
  scanner MCP actif doit se connecter au serveur et le connaître à l'avance.
  Le corpus étant construit autour de nos classes d'alerte, la conclusion est
  qu'aucun outil évalué ne couvre ces classes de risque, pas que l'un surpasse
  l'autre. Approches complémentaires.
- **Évasion adversariale** (`docs/BANC_EVASION.md`) : 10 techniques réellement
  envoyées à un serveur du lab (gzip, méthode en Unicode échappé, clé `method`
  dupliquée, lot JSON-RPC, chunked, casse d'en-têtes, corps surdimensionné, h2c,
  WebSocket ; puis, en mission 7-bis, barre oblique échappée et gros corps
  caché dans `params`), sur `tools/list`, `tools/call` et la désynchronisation.
  Après correction du paquet Zeek (score B), Zeek seul (la voie de déploiement
  continu) détecte 8 évasions sur 10 ; il ne lui échappe que la méthode poussée
  au-delà de sa fenêtre de corps, limite structurelle. L'union des deux sondes
  détecte les 10, mais seulement si les deux sont déployées sur le même trafic.
- **Serveurs éphémères** (`docs/EXP_EPHEMERITE.md`) : simulation seedée, ancrée sur
  une mesure de terrain (arXiv:2608.00150, 41,6 % des serveurs MCP disparaissent
  sous 3 jours), puis validation avec de vrais conteneurs. Résultat : les deux
  paradigmes sont COMPLÉMENTAIRES. Un scanner actif voit l'EXISTENCE d'un serveur,
  même inactif, s'il connaît son adresse ; la sonde passive voit l'USAGE (qui
  appelle, quels outils) et l'exploitation elle-même, car une attaque produit du
  trafic. Le passif voit plus de serveurs au-delà d'environ 1 à 2 requêtes par vie
  moyenne (en simulation, sous conditions). Recommandation : déploiement hybride.
- **Conformité des SDK** (`docs/CONFORMITE.md`) : le SDK officiel Python négocie
  et rejette la désynchronisation (CONFORME 2026-07-28) , comme le SDK officiel
  TypeScript 2.4.0 et 2.5.0 (un constat contraire, publié ici auparavant, était FAUX).
- **Débit et architecture** (`docs/PERFORMANCES.md`, `docs/ARCHITECTURE.md`) :
  débit des deux sondes en paquets/s et Mb/s ; Python pour la recherche
  hors-ligne, Zeek pour le déploiement continu, même source de règles.
- **TLS et journal de proxy inverse** (`docs/DEPLOIEMENT_PROXY.md`, `docs/EVALUATION.md`
  partie 6) : derrière un proxy qui termine le TLS, la révision 2026-07-28 expose
  méthode, outil et version dans des en-têtes, que le proxy journalise sans lire
  le corps (seule la PRÉSENCE d'une authentification est notée). Mesuré : le
  journal du proxy est juste sur 5 des 6 scénarios 2026-07-28 et seul à voir un
  rebinding ; il est trompé par la désynchronisation et aveugle à l'époque
  héritée ; devant le proxy, les sondes réseau ne voient rien.
- **Sonde active de confirmation** (`docs/SONDE_ACTIVE.md`, M9.1) : UNE requête
  en lecture seule (server/discover ou initialize, jamais tools/call, jamais de
  jeton) vers un candidat signalé par la sonde passive ou un balayage des plages
  déclarées. Désactivée par défaut. Mesuré : un serveur MCP en HTTPS sans proxy,
  invisible au passif hors poignée de main TLS, est classé « MCP protégé » sans
  que l'authentification soit contournée ; un serveur sans trafic est retrouvé
  au balayage ; limite mesurée sans nom connu.
- **Serveurs MCP publics** (`docs/REGISTRE_MCP.md`, M9.2) : le nom TLS (SNI) et
  les requêtes DNS des postes sont comparés aux 30 404 noms d'hôte publiés dans
  le registre MCP officiel (instantané du 2026-11-09, CC0). Mesuré : 1 faux
  positif sur 6 088 noms de trafic tiers antérieur à MCP (nom générique).
- **Inventaire des postes** (`docs/INVENTAIRE_POSTE.md`, M9.3) : un pack osquery
  relève les configurations MCP des clients (sans en lire le contenu), les
  processus serveurs MCP et leurs ports ; les serveurs stdio, invisibles à
  toute sonde réseau, entrent dans le même graphe Neo4j. Postes gérés seulement.
- **Fusion et couverture** (`docs/FUSION.md`, `docs/COUVERTURE.md`, M9.5) : un
  serveur vu par plusieurs sources devient un seul nœud (sources, confiance,
  corroboration) ; tableau final de ce que chaque source voit, situation par
  situation ; détecteur hybride ajouté à l'expérience d'éphémérité.
- **Pistes évaluées et non retenues** (M9.4) : un classifieur de forme du trafic
  chiffré (`docs/CLASSIFIEUR_TLS.md`) dont le bon score cachait un biais de notre
  générateur, démontré par un contrôle ; une étude eBPF écrite seulement
  (`docs/ETUDE_EBPF.md`).
- **Modèle de menace** (`docs/MODELE_DE_MENACE.md`) : biens, attaquants,
  hors-périmètre (TLS, NAT, logique applicative), et surtout l'hypothèse de
  placement de la sonde (TAP/miroir, commuté, est-ouest, pods Kubernetes,
  conteneurs du même hôte, trafic local) avec, pour chacun, ce qui est vu,
  partiel ou invisible.

Corpus porté en **v1.6** : `clients-reels/` (v1.4), vrai trafic 2026-07-28 du
client officiel Python (v1.5), journaux Zeek régénérés avec le paquet corrigé en
mission 7-bis (v1.6) ; auparavant `test-aveugle/` et `negatifs-difficiles/`
(`CHANGELOG.md`).

---

## Limites, et comment elles sont traitées

Ce projet reste une preuve de concept. Les trois limites initialement
identifiées ont fait l'objet d'un traitement concret ; elles sont listées ici
avec leur état réel.

**1. Capture temps réel (traitée).** La capture PCAP ponctuelle est complétée
par un mode continu `analyzer/rachidar_live.py` : tcpdump tourne en rotation
et déclenche l'analyse (empreinte + TLS) de chaque fichier dès sa clôture,
produisant un flux d'alertes quasi temps réel avec les outils déjà présents.
Zeek reste l'option recommandée au-delà d'un certain débit (voir ci-dessous).

```bash
# SANS sudo : seul tcpdump demandera les droits de capture.
python3 analyzer/rachidar_live.py --iface lo --rotate 30 \
    --tls-logfile logs/mcp-tls.log --purge
```

**2. Trafic chiffré TLS (traitée).** Le module `analyzer/tls_metadata.py`
(bibliothèque standard uniquement, sans scapy) extrait le **SNI** et
l'empreinte **JA3** des `ClientHello` TLS, qui circulent en clair avant le
chiffrement. Il permet d'inventorier un endpoint MCP en HTTPS et de repérer un
client JA3 inattendu. La portée est assumée : couverture par métadonnées, pas
inspection de contenu. Règle associée : `rules/sigma/mcp_tls_observe.yml`.

```bash
python3 analyzer/tls_metadata.py capture.pcap --logfile logs/mcp-tls.log
```

**3. Correspondance MITRE (traitée).** Le document `docs/MITRE_MAPPING.md`
formalise, règle par règle, la technique ATT&CK/ATLAS la plus proche avec un
**niveau de confiance explicite**, et introduit un namespace interne stable
`mcp-rachidar.mcp00x` pour le vecteur MCP réel. Les approximations ne sont plus
subies mais documentées et traçables ; le double marquage des règles Sigma
(technique approchée + namespace interne) est délibéré. Ce travail alimente le
vide taxonomique identifié par la Cloud Security Alliance (mai 2026).

**4. Limites révélées par le trafic réel (mission 2).** Le passage d'un PCAP
fabriqué à des captures réelles a mis au jour deux défauts, corrigés, et deux
limites, documentées :

- corrigé : réponse découpée en plusieurs segments TCP et encodée en chunked
  (mcp-pinot) : la liste des outils exposés était perdue ; l'analyseur
  réassemble désormais les flux ;
- corrigé : le dashboard insérait sans échappement des valeurs issues du
  trafic (risque de XSS stocké chez l'analyste) ;
- limite : `REBINDING_DNS` prend un nom DNS interne légitime pour une
  attaque, sauf si la politique le déclare ;
- limite : le seuil de `FREQUENCE_ANORMALE` (18 appels en 10 s, 8 à l'origine) est
  calibré en laboratoire ; il doit venir d'une baseline.

---

## Auteur

**AGRO Tchêgoun Rachidi** (Bénin, [ORCID 0009-0000-4594-1734](https://orcid.org/0009-0000-4594-1734)), autodidacte en cybersécurité et ingénierie de la sécurité.

**Contact :** via GitHub

**Citer ce travail :** version archivée v0.12-article, citée par l'article :
[doi:10.5281/zenodo.25451805](https://doi.org/10.5281/zenodo.25451805) (fichier [CITATION.cff](CITATION.cff)). Le badge DOI en haut de
cette page mène toujours à la version la plus récente.

**Article (prépublication) :** [doi:10.5281/zenodo.25453887](https://doi.org/10.5281/zenodo.25453887).

---

## Références principales

- Radosevich & Halloran (2025). *Anthropic's Model Context Protocol Allows Major Security Exploits.* arXiv:2504.03767
- Hasan et al. (2025). *Security and Maintainability Analysis of Published MCP Servers.*
- Cloud Security Alliance (2026). *MCP Security Guidance.* Mai 2026.
- Jamshidi et al. (2025). *Defending Against Tool Poisoning Attacks in MCP.*
- OWASP Top 10 for LLM Applications, 2025.
- CVE-2025-49596, CVE-2025-66414, CVE-2026-49257 (NVD/NIST)

**Valeurs de test.** L'ancien mot de passe Neo4j par défaut et le jeton `sk-test-` présents dans ce
dépôt et son historique sont des valeurs de test, inactives.
