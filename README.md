# MCP-SENTINEL

Détection réseau des serveurs MCP vulnérables pour analystes SOC

---

## Le problème qu'on a essayé de résoudre

Depuis fin 2024, les agents IA (Claude, ChatGPT, Gemini...) ne travaillent plus seuls. Ils se connectent aux outils et données internes des entreprises via un protocole standardisé appelé **MCP** (Model Context Protocol), inventé par Anthropic. Concrètement, chaque entreprise déploie un "serveur MCP" qui sert de pont entre ses systèmes internes et les agents IA qui en ont besoin.

Ce pont, quand il est mal configuré, devient une porte d'entrée pour les attaquants. Des chercheurs ont documenté les failles en question dès 2025 : absence d'authentification, rebinding DNS, confused deputy... Leurs travaux sont sérieux. Mais ils ont tous raisonné du même angle : celui du développeur qui lit le code source du serveur.

L'analyste SOC, lui, n'a pas ce code. Il surveille le réseau, lit des logs, gère des alertes. Aucun outil ne lui permettait de détecter, simplement en observant le trafic réseau, qu'un serveur MCP non authentifié tourne quelque part sur son périmètre.

MCP-SENTINEL est une première réponse à ce manque. Ce n'est pas un produit fini. C'est une preuve de concept reproductible, construite pour montrer que la détection réseau des serveurs MCP vulnérables est réalisable avec des outils open source, même sur une machine aux ressources limitées.

---

## Comment le système fonctionne

Le système est organisé en cinq couches qui s'enchaînent :

**Couche 1 : Découverte**, identification des flux HTTP/SSE sur le réseau, en mode passif (écoute) ou actif (sondage périodique).

**Couche 2 : Empreinte protocolaire**, le trafic MCP a une signature reconnaissable : des messages JSON-RPC 2.0 avec des méthodes spécifiques (`initialize`, `tools/list`, `tools/call`...). Un script Python lit les captures réseau (PCAP) et identifie ces signatures.

**Couche 3 : Détection**, des règles au format Sigma décrivent les patterns dangereux (absence d'en-tête Authorization, incohérence de l'en-tête Host, exposition non authentifiée de la liste d'outils). Ces règles sont converties en requêtes Lucene pour Wazuh.

**Couche 4 : Inventaire**, les serveurs MCP détectés et leurs relations (quel agent parle à quel serveur, quels outils sont exposés) sont stockés dans un graphe Neo4j. Cela répond aux questions de gouvernance : où sont mes serveurs MCP, qui les expose, quels outils sont accessibles ?

**Couche 5 : Restitution**, un tableau de bord web affiche l'inventaire, les alertes Wazuh et les métriques de fiabilité de la détection.

---

## Vulnérabilités reproduites

Le labo reproduit trois classes d'attaques documentées dans la littérature récente :

**CVE-2025-49596** (CVSS 4.0 : 9.4, source GitHub) : MCP Inspector, l'outil officiel de débogage d'Anthropic, acceptait n'importe quelle requête sans vérification d'identité dans ses versions antérieures à 0.14.1. La preuve est simple : la version vulnérable répond `200 OK` à une requête sans jeton, la version corrigée répond `401 Unauthorized` avant même de traiter quoi que ce soit.

**CVE-2025-66414** (CVSS 3.1 : 8.1, source NVD) : le SDK MCP officiel en TypeScript (versions < 1.24.0) ne vérifiait pas l'en-tête `Host` des requêtes entrantes. Un site web malveillant peut exploiter cette faille pour faire parler le navigateur d'une victime à son serveur MCP local, sans que le serveur ne réalise que la requête vient d'ailleurs.

**CVE-2026-49257** (CVSS 3.1 : 10.0, source GitHub) : le serveur MCP `mcp-pinot` (versions <= 3.0.1) expose sans authentification la totalité de ses outils d'accès à une base de données Apache Pinot. Comme il dispose de ses propres identifiants d'administrateur, n'importe qui sur le réseau peut lui demander d'exécuter du SQL arbitraire en son nom. C'est ce qu'on appelle un "confused deputy" : le serveur utilise son autorité de confiance au profit d'un appelant qui ne devrait pas en bénéficier.

---

## Structure du dépôt

```
mcp-sentinel-lab/
│
├── analyzer/
│   ├── mcp_common.py           # Briques partagées (constantes, parsing, règles)
│   ├── mcp_fingerprint.py      # Analyse PCAP (sécurité + graphe agents/outils)
│   ├── neo4j_peupler.py        # Peuplement du graphe Neo4j (couche 4)
│   ├── tls_metadata.py         # Métadonnées TLS (SNI + JA3), couverture HTTPS
│   ├── sentinel_live.py        # Capture + analyse en continu (tcpdump rotatif)
│   └── zeek_parser.py          # Lecture de http.log Zeek (voir docs/ZEEK.md)
│
├── targets/
│   ├── mcp-inspector-vuln/     # CVE-2025-49596 : Inspector 0.13.0 (vulnérable)
│   ├── mcp-inspector-patched/  # Témoin : Inspector 0.14.1 (corrigé)
│   ├── mcp-dnsrebind-vuln/     # CVE-2025-66414 : SDK MCP 1.23.0 (vulnérable)
│   ├── mcp-dnsrebind-patched/  # Témoin : SDK 1.24.0 + protection active (403)
│   ├── mcp-pinot-vuln/         # CVE-2026-49257 : mcp-pinot 3.0.1
│   └── fake-pinot/             # Faux serveur Pinot pour prouver le confused deputy
│
├── rules/
│   ├── sigma/                  # Règles de détection au format Sigma (universel)
│   │   ├── mcp_auth_absente.yml
│   │   ├── mcp_rebinding_dns.yml
│   │   ├── mcp_confused_deputy.yml
│   │   └── mcp_tls_observe.yml      # Couverture TLS (SNI/JA3)
│   └── wazuh/                  # Requêtes Lucene générées pour Wazuh Indexer
│       └── mcp_sentinel_queries.txt
│
├── tests/                      # Suite pytest + corpus étiqueté + métriques
│   ├── corpus.py               # Trafic malveillant + bénin annoté (faux positifs)
│   ├── validation_detection.py # Matrice de confusion, précision/rappel/F1
│   ├── test_detections.py      # Tests de la logique de détection
│   └── test_tls_metadata.py    # Tests du parseur TLS (SNI/JA3)
│
├── logs/                       # Alertes produites par le script (JSON Lines)
├── docs/
│   ├── JOURNAL.md              # Journal de bord : décisions, preuves, bilans
│   └── MITRE_MAPPING.md        # Correspondance ATT&CK/ATLAS formalisée
└── docker-compose.yml          # Orchestration de l'ensemble du labo
```

---

## Prérequis

Pour reproduire ce labo, il faut :

- Ubuntu 22.04 ou 24.04 (testé sur 7.2 Go de RAM et 4 cœurs)
- Docker et Docker Compose
- Python 3.10 ou supérieur
- Les bibliothèques Python : `scapy`, `sigma-cli`, `pysigma-backend-opensearch`
- `tcpdump` (généralement préinstallé sur Ubuntu)

Wazuh (optionnel pour la couche 3) : l'installation Docker officielle de Wazuh 4.x fonctionne, mais elle nécessite au moins 4 Go de RAM disponibles. Sur une machine de 8 Go, il vaut mieux ne pas faire tourner les conteneurs cibles et Wazuh en même temps.

---

## Reproduire en 5 commandes

Le chemin le plus court, sans Docker, à partir du PCAP de démonstration versionné :

```bash
git clone https://github.com/AGRO-Rachidi/MCP-Sentinel.git && cd MCP-Sentinel
pip install -r requirements.txt --break-system-packages   # scapy, pytest, sigma-cli...
pytest -q                                                 # suite de tests
python3 analyzer/mcp_fingerprint.py tests/fixtures/demo-mcp.pcap \
    --logfile logs/mcp-sentinel.log --graphlog logs/mcp-graph.log
sigma check rules/sigma/*.yml                             # 0 erreur attendu
```

Pour la chaîne complète (analyse, Neo4j, dashboard) : `bash scripts/run_pipeline.sh`.
La procédure détaillée avec conteneurs cibles suit ci-dessous.

## Reproduire le labo (détaillé)

### 1. Cloner le dépôt

```bash
git clone https://github.com/AGRO-Rachidi/MCP-Sentinel.git
cd MCP-Sentinel
```

### 2. Installer les dépendances Python

```bash
pip3 install scapy sigma-cli pysigma-backend-opensearch --break-system-packages
```

### 3. Construire et démarrer une cible vulnérable

```bash
docker compose build target-dnsrebind-vuln
docker compose up -d target-dnsrebind-vuln
```

### 4. Capturer du trafic MCP

```bash
sudo tcpdump -i lo -w /tmp/mcp-test.pcap 'tcp port 6300' &
TCPDUMP_PID=$!

# Générer du trafic de test
curl -s -X POST http://127.0.0.1:6300/mcp \
  -H "Content-Type: application/json" \
  -H "Accept: application/json, text/event-stream" \
  -d '{"jsonrpc":"2.0","id":1,"method":"tools/list","params":{}}' > /dev/null

sudo kill $TCPDUMP_PID
```

### 5. Analyser la capture

```bash
python3 analyzer/mcp_fingerprint.py /tmp/mcp-test.pcap \
  --logfile logs/mcp-sentinel.log \
  --graphlog logs/mcp-graph.log
```

### 6. Valider les règles Sigma

```bash
sigma check rules/sigma/*.yml
```

Résultat attendu : `Found 0 errors, 0 condition errors and 0 issues.`

---

## Résultats obtenus

Sur une capture de 30 paquets générée en conditions contrôlées, le système détecte correctement les trois classes de vulnérabilités décrites dans `docs/REFERENCES.md` :

| CVE | Type d'alerte | Sévérité | Détecté |
|-----|---------------|----------|---------|
| CVE-2025-49596 | AUTH_ABSENTE | CRITIQUE | Oui |
| CVE-2025-66414 | REBINDING_DNS | HAUTE | Oui |
| CVE-2026-49257 | INVENTAIRE_OUTILS_EXPOSE | CRITIQUE | Oui |

Chaque classe dispose d'un **groupe témoin** (version corrigée) validant le
contraste sur un test identique :

| CVE | Cible vulnérable | Cible témoin (corrigée) | Contraste attendu |
|-----|------------------|-------------------------|-------------------|
| CVE-2025-49596 | Inspector 0.13.0 → `200`/`500` | Inspector 0.14.1 → `401` | rejet avant traitement |
| CVE-2025-66414 | SDK 1.23.0 → `200` sur Host falsifié | SDK 1.24.0 + protection → `403` | rejet du Host illégitime |
| CVE-2026-49257 | mcp-pinot 3.0.1 → outils exposés | n/a (preuve par logs fake-pinot) | confused deputy tracé |

Les preuves expérimentales détaillées (requêtes exactes, logs de conteneurs, comparaison vulnérable/patché) sont documentées dans `docs/JOURNAL.md`.

---

## Validation fonctionnelle de la détection

Important : ce qui suit est une **validation fonctionnelle**, pas une
évaluation de performance. Le corpus est un trafic que nous avons nous-mêmes
fabriqué et nous-mêmes étiqueté, à partir de la définition des vulnérabilités.
Il sert à vérifier que la logique de détection se comporte comme prévu sur des
cas connus (y compris des cas bénins « piégeux »), et à empêcher les
régressions. Il ne mesure pas la performance de l'outil sur du trafic réel :
une telle évaluation, sur trafic tiers, est décrite comme proposition dans
`docs/PROPOSITION_EVALUATION.md`.

Le corpus (`tests/corpus.py`) mêle trafic malveillant et trafic bénin
(requêtes authentifiées, `Host` cohérent, `tools/list` légitime, jeton MCP
maison). Le même code que le chemin de production (`evaluer_requete`) est
exercé, ce qui exclut toute divergence entre ce qui tourne et ce qui est
vérifié.

```bash
python3 tests/validation_detection.py        # matrice de confusion (corpus interne)
pytest -q                                     # suite de tests, sans scapy ni Docker
```

Sur ce corpus interne (12 requêtes fabriquées, 6 malveillantes et 6 bénignes),
la détection classe correctement tous les cas (aucun faux positif ni faux
négatif). Ce résultat vaut pour ce corpus connu uniquement ; il valide le
comportement, il ne généralise rien.

---

## Limites, et comment elles sont traitées

Ce projet reste une preuve de concept. Les trois limites initialement
identifiées ont fait l'objet d'un traitement concret ; elles sont listées ici
avec leur état réel.

**1. Capture temps réel (traitée).** La capture PCAP ponctuelle est complétée
par un mode continu `analyzer/sentinel_live.py` : tcpdump tourne en rotation
et déclenche l'analyse (empreinte + TLS) de chaque fichier dès sa clôture,
produisant un flux d'alertes quasi temps réel avec les outils déjà présents.
Zeek reste l'option recommandée au-delà d'un certain débit (voir ci-dessous).

```bash
sudo python3 analyzer/sentinel_live.py --iface lo --rotate 30 \
    --filter 'tcp' --logfile logs/mcp-sentinel.log \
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
`mcp-sentinel.mcp00x` pour le vecteur MCP réel. Les approximations ne sont plus
subies mais documentées et traçables ; le double marquage des règles Sigma
(technique approchée + namespace interne) est délibéré. Ce travail alimente le
vide taxonomique identifié par la Cloud Security Alliance (mai 2026).

---

## Auteur

**Rachidi Tchêgoun AGRO** (Bénin), autodidacte en cybersécurité et ingénierie de la sécurité.

**Contact :** via GitHub

---

## Références principales

- Radosevich & Halloran (2025). *Anthropic's Model Context Protocol Allows Major Security Exploits.* arXiv:2504.03767
- Hasan et al. (2025). *Security and Maintainability Analysis of Published MCP Servers.*
- Cloud Security Alliance (2026). *MCP Security Guidance.* Mai 2026.
- Jamshidi et al. (2025). *Defending Against Tool Poisoning Attacks in MCP.*
- OWASP Top 10 for LLM Applications, 2025.
- CVE-2025-49596, CVE-2025-66414, CVE-2026-49257 (NVD/NIST)
