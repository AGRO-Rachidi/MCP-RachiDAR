# État de l'art : détection des serveurs MCP et de leur trafic

Ce document situe MCP-SENTINEL par rapport aux travaux et outils publiés. Il
résume chaque source fidèlement, sans extrapoler. Toutes les sources ont été
consultées le 2026-10-24 ; celles qui n'ont pas pu être lues à la source
primaire sont marquées NON VÉRIFIÉ.

## 1. Sources examinées

### 1.1 Cloudflare : détection du trafic MCP dans une passerelle cloud

- Source : « How Cloudflare detects MCP traffic and helps secure it »,
  blog Cloudflare, publié le 2026-08-14.
  https://blog.cloudflare.com/mcp-security-updates
- Ce qui est détecté : le fait qu'une requête soit du trafic MCP, puis le
  « shadow MCP » (connexion vers un serveur non approuvé) et le contournement
  des « MCP Server Portals » approuvés. Le signal principal est l'en-tête
  `MCP-Protocol-Version` ; l'article décrit aussi des heuristiques sur l'hôte,
  le chemin et le JSON-RPC, et mentionne les en-têtes `Mcp-Method` et
  `Mcp-Name` de la révision 2026-07-28 comme informations supplémentaires.
  Un tableau de bord montre serveurs, utilisateurs et volumes.
- Où et comment : dans Cloudflare Gateway (passerelle web sécurisée en
  ligne, dans le nuage), sur le trafic des appareils gérés qui y transite.
- Déchiffrement TLS : requis. L'article précise que le trafic chiffré doit
  passer par le déchiffrement TLS avant que Gateway inspecte ces en-têtes, et
  que les serveurs stdio locaux, les connexions hors réseau et le trafic
  exclu de l'inspection restent hors de vue.
- Ouvert : non (service commercial).
- Ce que l'article ne dit pas : rien sur la comparaison entre en-têtes et
  corps (désynchronisation), ni sur la conformité des serveurs.

### 1.2 arXiv 2608.00150 : serveurs MCP exposés sur Internet

- Source : N. Padilla, « Exposed by Design: A Dynamic Security Assessment of
  Internet-Facing MCP Servers at Scale », arXiv:2608.00150, 2026-07-31.
  https://arxiv.org/abs/2608.00150
- Méthode : découverte passive dans onze sources publiques (crt.sh,
  HuggingFace, GitHub, npm, Smithery, PyPI, Censys, FOFA, Shodan, glama.ai,
  pulsemcp.com), puis tests dynamiques ACTIFS avec l'outil Corvus (34 modules,
  10 classes de vulnérabilités propres à MCP), sur quatre campagnes en
  juillet 2026.
- Résultats rapportés (résumé de l'article) : 640 serveurs de production
  confirmés, 414 audités dynamiquement, 68 vulnérabilités signalables ;
  91,8 % des serveurs audités sans authentification OAuth ; 687 instances
  d'outils exposant une exécution de commandes sans contrôle d'accès ;
  **41,6 % des serveurs confirmés disparaissent en trois jours** entre deux
  campagnes.
- Ouvert : Corvus est annoncé comme publié en source ouverte.
- Lien avec MCP-SENTINEL : l'éphémérité mesurée justifie de conserver
  première et dernière observation et de pouvoir chasser dans des journaux
  archivés (M3.3). Le périmètre diffère : Internet et sondage actif d'un
  côté, réseau interne et écoute passive de l'autre.

### 1.3 arXiv 2607.11086 : fiabilité des scanners MCP

- Source : P. Chen, B. An, M. Wu, B. Wan, G. Hong, J. Chen, X. Pan, J. Dai,
  M. Yang, « Rethinking MCP Security: A Large-Scale Study of Runtime MCP
  Servers and Security Scanner Reliability », arXiv:2607.11086, 2026-07-13.
  https://arxiv.org/abs/2607.11086
- Méthode : MCPZoo, collection de 64 611 serveurs MCP uniques (113 927 au
  total), dont plus de 37 288 utilisables en analyse dynamique, construite
  par un cadre multi-agents qui transforme des dépôts en services.
- Résultat rapporté : les scanners existants déclarent 96,89 % des serveurs
  à risque, mais une validation manuelle montre que **moins de 50 % des
  alertes échantillonnées sont de vrais positifs**, avec des incohérences
  entre scanners.
- Ouvert : interface de requête publique annoncée.
- Lien avec MCP-SENTINEL : avertissement direct contre les chiffres de
  détection non validés. C'est pourquoi nos résultats sont présentés comme
  une validation fonctionnelle, avec vérité terrain indépendante, et non
  comme une performance (docs/PROPOSITION_EVALUATION.md).

### 1.4 arXiv 2604.10534 : apprentissage automatique sur descriptions d'outils

- Source : T. Mattsson, S. Nyberg, A. Borg, R. Britto, « Machine
  Learning-Based Detection of MCP Attacks », arXiv:2604.10534, 2026-04-12.
  https://arxiv.org/abs/2604.10534
- Ce qui est détecté : des descriptions d'outils MCP malveillantes, en
  classification binaire (malveillant ou bénin) et multiclasse (type
  d'attaque), avec des modèles classiques et profonds comparés à une base à
  règles.
- Résultats rapportés : plusieurs modèles atteignent 100 % de F1 en binaire ;
  en multiclasse, SVC 90,56 % et BERT 88,33 % de F1. Un intergiciel classe
  les outils avant exécution et bloque ceux jugés dangereux.
- Où : côté client, avant l'exécution (analyse du texte des descriptions),
  pas sur le réseau.
- Ouvert : NON VÉRIFIÉ (le résumé ne le précise pas).
- Lien avec MCP-SENTINEL : complémentaire. Ce travail juge le CONTENU des
  outils ; MCP-SENTINEL juge l'EXPOSITION et le comportement protocolaire
  observés sur le réseau.

### 1.5 arXiv 2609.19091 : visibilité de MCP pour les NIDS classiques

- Source : M. A. Sohail, « When Agents Look Like Beacons: NIDS Evasion by
  Model Context Protocol Traffic », arXiv:2609.19091, 2026-09-16.
  https://arxiv.org/abs/2609.19091 (source trouvée lors de la vérification,
  absente de la consigne initiale)
- Méthode : banc d'essai Docker, onze profils de trafic, trois conditions TLS
  (opaque, inspecté, clair) ; Suricata (règles ET Open) et RITA (score de
  balise comportementale).
- Résultat rapporté : dans ce périmètre, le trafic MCP échappe à la
  détection : score de balise 0,0 et quasiment aucune alerte de contenu.
  L'auteur propose un standard d'indication réseau propre aux agents (ALPN
  dédié, en-têtes hors bande).
- Lien avec MCP-SENTINEL : confirme qu'un NIDS générique ne voit pas MCP sans
  règles dédiées, ce que comble notre paquet Zeek. Rejoint aussi notre
  constat sur `FREQUENCE_ANORMALE` : une cadence machine n'est pas, à elle
  seule, un indice de compromission (tests/fixtures/README.md).

### 1.6 OWASP MCP Top 10, MCP09:2025 « Shadow MCP Servers »

- Source : OWASP MCP Top 10 (projet en phase 3, « beta release and pilot
  testing ») https://owasp.org/www-project-mcp-top-10/ ; entrée MCP09 :
  https://owasp.org/www-project-mcp-top-10/2025/MCP09-2025%E2%80%93Shadow-MCP-Servers
- Définition : déploiements MCP non approuvés ou non supervisés, hors de la
  gouvernance de sécurité, souvent lancés pour tester, avec identifiants par
  défaut ou configurations permissives.
- Recommandations pertinentes : registre centralisé où chaque instance est
  enregistrée (propriétaire, finalité, version, points d'accès) ; découverte
  continue, dont « deploy passive network sensors to identify MCP traffic
  patterns » ; intégration aux playbooks de chasse ; indicateurs comme des
  hôtes non enregistrés exposant `/mcp`.
- Lien avec MCP-SENTINEL : la politique déclarative (`policy/mcp_autorises.yml`)
  joue le rôle du registre, la sonde passive celui du capteur, et
  `SERVEUR_NON_DECLARE` matérialise MCP09.

### 1.7 NSA : guide de sécurité MCP

- Source annoncée par la consigne : « guide NSA sur la sécurité de MCP (juin
  2026) ».
- Constat de vérification : le document trouvé est une fiche d'information
  (Cybersecurity Information Sheet) du Artificial Intelligence Security
  Center de la NSA, intitulée d'après les sources secondaires « Model Context
  Protocol (MCP): Security Design Considerations for AI-Driven Automation »,
  datée de **mai 2026** (communiqué du 2026-05-20 selon ExecutiveGov, article
  du 2026-05-21), et non de juin 2026.
  https://www.nsa.gov/Portals/75/documents/Cybersecurity/CSI_MCP_SECURITY.pdf
- NON VÉRIFIÉ à la source primaire : le site nsa.gov a refusé l'accès
  automatisé (HTTP 403) depuis l'environnement de travail ; titre, date et
  contenu reposent sur la presse spécialisée
  (https://www.executivegov.com/articles/nsa-model-context-protocol-deployment).
  Selon cette source : vigilance accrue en production, authentification et
  validation des entrées toujours essentielles, risques de sérialisation, de
  frontières de confiance et de détournement d'agents à traiter à l'échelle de
  tout l'environnement MCP. À relire dans le PDF avant toute citation.

## 2. Tableau comparatif

| Travail | Ce qui est détecté | Où | Passif ou actif | Déchiffrement TLS | Ouvert |
|---------|--------------------|----|-----------------|-------------------|--------|
| Cloudflare Gateway (2026-08) | trafic MCP, shadow MCP, contournement de portail | nuage (passerelle en ligne) | en ligne : observe et bloque | requis | non |
| Corvus, arXiv 2608.00150 | vulnérabilités de serveurs exposés (10 classes) | Internet | découverte passive puis tests actifs | sans objet (client de test) | oui (annoncé) |
| MCPZoo, arXiv 2607.11086 | fiabilité des scanners ; risques des serveurs | banc d'analyse dynamique | actif (exécution des serveurs) | sans objet | interface publique |
| arXiv 2604.10534 | descriptions d'outils malveillantes | poste client (intergiciel) | analyse de texte avant exécution | sans objet | NON VÉRIFIÉ |
| arXiv 2609.19091 | (mesure) visibilité de MCP pour Suricata et RITA | banc Docker | passif | trois conditions testées | NON VÉRIFIÉ |
| OWASP MCP09 | taxonomie et recommandations | n/a | recommande capteurs passifs | n/a | oui (référentiel) |
| NSA CSI (mai 2026) | recommandations de conception | n/a | n/a | n/a | public (NON VÉRIFIÉ en primaire) |
| **MCP-SENTINEL** | absence d'auth, rebinding DNS, inventaire exposé, désynchronisation en-tête/corps, version, serveur non déclaré, outil non autorisé, éphémérité | **réseau local** (PCAP ou Zeek) | **passif** | requis pour le contenu ; sinon métadonnées TLS (SNI, JA3) | **oui** (Apache-2.0) |

## 3. Positionnement

À notre connaissance, à la date du 24 octobre 2026, et dans le périmètre des
sources examinées ci-dessus (complétées par des recherches ciblées sur des
scripts Zeek et des règles Suricata dédiés à MCP, qui n'ont trouvé que des
serveurs MCP enveloppant ces outils, pas des détecteurs), aucun outil ouvert
ne combine :

1. une détection **passive** sur le réseau local, à partir de captures ou de
   journaux Zeek déjà présents dans un SOC, sans agent sur les postes ni
   passerelle en nuage ;
2. la reconnaissance des **deux époques** du protocole (poignée de main
   `initialize` et révision 2026-07-28 sans état) ;
3. la détection de la **désynchronisation en-tête / corps** interdite par la
   révision 2026-07-28, avec une sévérité modulée par la réponse du serveur ;
4. une **politique déclarative** confrontée au trafic (serveurs fantômes au
   sens d'OWASP MCP09, outils non autorisés, versions obsolètes) ;
5. un **jeu de données** de trafic réel de laboratoire, étiqueté, publié avec
   ses scripts de génération.

Ce qui a été vérifié : le contenu des sept sources ci-dessus (six en source
primaire, la fiche NSA par la presse seulement), et l'absence, dans les
résultats de recherche, de paquet Zeek ou de jeu de règles Suricata de
détection MCP. Ce qui ne l'a pas été : une revue systématique de la
littérature et des produits commerciaux. La formulation doit rester prudente
dans l'article.

Limites propres à MCP-SENTINEL, à rappeler en regard : validation sur trafic
de laboratoire uniquement ; contenu invisible sans déchiffrement TLS ; aucune
évaluation de performance sur trafic tiers à ce jour.
