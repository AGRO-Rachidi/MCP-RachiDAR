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

**Couche 1 : Découverte** — identification des flux HTTP/SSE sur le réseau, en mode passif (écoute) ou actif (sondage périodique).

**Couche 2 : Empreinte protocolaire** — le trafic MCP a une signature reconnaissable : des messages JSON-RPC 2.0 avec des méthodes spécifiques (`initialize`, `tools/list`, `tools/call`...). Un script Python lit les captures réseau (PCAP) et identifie ces signatures.

**Couche 3 : Détection** — des règles au format Sigma décrivent les patterns dangereux (absence d'en-tête Authorization, incohérence de l'en-tête Host, exposition non authentifiée de la liste d'outils). Ces règles sont converties en requêtes Lucene pour Wazuh.

**Couche 4 : Inventaire** — les serveurs MCP détectés et leurs relations (quel agent parle à quel serveur, quels outils sont exposés) sont stockés dans un graphe Neo4j. Cela répond aux questions de gouvernance : où sont mes serveurs MCP, qui les expose, quels outils sont accessibles ?

**Couche 5 : Restitution** — un tableau de bord web affiche l'inventaire, les alertes Wazuh et les métriques de fiabilité de la détection.

---

## Vulnérabilités reproduites

Le labo reproduit trois classes d'attaques documentées dans la littérature récente :

**CVE-2025-49596** (CVSS 9.4) : MCP Inspector, l'outil officiel de débogage d'Anthropic, acceptait n'importe quelle requête sans vérification d'identité dans ses versions antérieures à 0.14.1. La preuve est simple : la version vulnérable répond `200 OK` à une requête sans jeton, la version corrigée répond `401 Unauthorized` avant même de traiter quoi que ce soit.

**CVE-2025-66414** (CVSS 8.1) : le SDK MCP officiel en TypeScript (versions < 1.24.0) ne vérifiait pas l'en-tête `Host` des requêtes entrantes. Un site web malveillant peut exploiter cette faille pour faire parler le navigateur d'une victime à son serveur MCP local, sans que le serveur ne réalise que la requête vient d'ailleurs.

**CVE-2026-49257** (CVSS 10.0) : le serveur MCP `mcp-pinot` (versions <= 3.0.1) expose sans authentification la totalité de ses outils d'accès à une base de données Apache Pinot. Comme il dispose de ses propres identifiants d'administrateur, n'importe qui sur le réseau peut lui demander d'exécuter du SQL arbitraire en son nom. C'est ce qu'on appelle un "confused deputy" : le serveur utilise son autorité de confiance au profit d'un appelant qui ne devrait pas en bénéficier.

---

## Structure du dépôt

```
mcp-sentinel-lab/
│
├── analyzer/
│   ├── mcp_fingerprint.py      # Script d'analyse PCAP (version 1)
│   └── mcp_fingerprint_v2.py   # Version 2 avec sortie JSON Lines pour Wazuh
│
├── targets/
│   ├── mcp-inspector-vuln/     # CVE-2025-49596 : Inspector 0.13.0 (vulnérable)
│   ├── mcp-inspector-patched/  # Témoin : Inspector 0.14.1 (corrigé)
│   ├── mcp-dnsrebind-vuln/     # CVE-2025-66414 : SDK MCP 1.23.0
│   ├── mcp-pinot-vuln/         # CVE-2026-49257 : mcp-pinot 3.0.1
│   └── fake-pinot/             # Faux serveur Pinot pour prouver le confused deputy
│
├── rules/
│   ├── sigma/                  # Règles de détection au format Sigma (universel)
│   │   ├── mcp_auth_absente.yml
│   │   ├── mcp_rebinding_dns.yml
│   │   └── mcp_confused_deputy.yml
│   └── wazuh/                  # Requêtes Lucene générées pour Wazuh Indexer
│       └── mcp_sentinel_queries.txt
│
├── logs/                       # Alertes produites par le script (JSON Lines)
├── docs/                       # Journal de bord : décisions, preuves, bilans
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

## Reproduire le labo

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
python3 analyzer/mcp_fingerprint_v2.py /tmp/mcp-test.pcap \
  --logfile logs/mcp-sentinel.log
```

### 6. Valider les règles Sigma

```bash
sigma check rules/sigma/*.yml
```

Résultat attendu : `Found 0 errors, 0 condition errors and 0 issues.`

---

## Résultats obtenus

Sur une capture de 30 paquets générée en conditions contrôlées, le système détecte correctement les trois classes de vulnérabilités du tableau 3.2 du mémoire :

| CVE | Type d'alerte | Sévérité | Détecté |
|-----|---------------|----------|---------|
| CVE-2025-49596 | AUTH_ABSENTE | CRITIQUE | Oui |
| CVE-2025-66414 | REBINDING_DNS | HAUTE | Oui |
| CVE-2026-49257 | INVENTAIRE_OUTILS_EXPOSE | CRITIQUE | Oui |

Les preuves expérimentales détaillées (requêtes exactes, logs de conteneurs, comparaison vulnérable/patché) sont documentées dans `docs/JOURNAL.md`.

---

## Limites connues

Ce projet est une preuve de concept, pas un outil de production. Quelques points à garder en tête si on l'utilise ou qu'on le fait évoluer :

Les alertes sont produites par capture PCAP et non en temps réel continu. Pour un déploiement SOC réel, il faudrait coupler le script à une capture live permanente (Zeek ou une interface tcpdump en mode continu) plutôt qu'à des fichiers PCAP ponctuels.

Les règles Sigma ne couvrent pas le trafic MCP chiffré (TLS). En production, la majorité des serveurs MCP exposés publiquement utilisent HTTPS. Une extension vers l'analyse de métadonnées TLS (JA3, SNI) serait nécessaire.

Les codes de technique MITRE ATT&CK utilisés dans les règles Sigma sont des approximations. Aucune technique officielle n'existe encore dans MITRE ATT&CK ou MITRE ATLAS pour les vecteurs d'attaque MCP spécifiques. C'est précisément le vide que ce travail commence à documenter.

---

## Auteur

**Rachidi Tchêgoun AGRO** — étudiant ingénieur à l'ENSGMM/UNSTIM (Abomey, Bénin), autodidacte en cybersécurité et ingénierie de la sécurité.

**Contact :** via GitHub

---

## Références principales

- Radosevich & Halloran (2025). *Anthropic's Model Context Protocol Allows Major Security Exploits.* arXiv:2504.03767
- Hasan et al. (2025). *Security and Maintainability Analysis of Published MCP Servers.*
- Cloud Security Alliance (2026). *MCP Security Guidance.* Mai 2026.
- Jamshidi et al. (2025). *Defending Against Tool Poisoning Attacks in MCP.*
- OWASP Top 10 for LLM Applications, 2025.
- CVE-2025-49596, CVE-2025-66414, CVE-2026-49257 (NVD/NIST)
