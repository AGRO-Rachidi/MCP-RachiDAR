# Journal de bord, MCP-SENTINEL

Journal de bord du projet MCP-SENTINEL (auteur : AGRO Rachidi). « Nous » y
désigne le travail du projet. Le projet est publié au nom d'AGRO Rachidi.

## Écarts assumés par rapport au cahier des charges initial

| Date | Sujet | Cahier des charges | Décision retenue | Justification |
|------|-------|-------------------|-------------------|----------------|
| 2026-09-01 | Planning | 36 semaines, soutenance oct. 2027, article IEEE | 16 semaines, objectif preprint mi-janvier | Rythme resserré assumé par l'auteur |
| 2026-09-01 | Poste attaquant | Kali comme VM VirtualBox (2 Go / 2 vCPU), cahier des charges (dimensionnement) | Kali conservé comme VM (pas de conteneur) | Outils déjà installés et maîtrisés par l'auteur ; investissement à préserver |
| 2026-09-01 | Environnement de test | Metasploitable2 mentionné dans l'inventaire initial de la VM | Metasploitable2 désinstallé | Hors périmètre : cible des attaques réseau génériques, pas des serveurs MCP |
| 2026-09-01 | Exécution du labo | Le cahier des charges suppose une machine 16-32 Go RAM permettant l'exécution simultanée de tous les rôles | **Modèle séquentiel en deux phases** (voir ci-dessous) sur machine 7.2 Go RAM réelle | Contrainte matérielle réelle ; s'appuie sur le protocole de reproductibilité déjà prévu protocole de reproductibilité (capture PCAP + rejeu) |

| 2026-09-03 | Liste des CVE cibles, classe "confused deputy" | CVE-2026-13341 citée comme référence | Remplacée par **CVE-2026-49257** (mcp-pinot) | CVE-2026-13341 concerne en réalité une injection de prompt indirecte (Kong Konnect), pas un cas de confused deputy, erreur de citation trouvée et corrigée avant construction de la cible |

## Modèle d'exécution séquentiel (semaine 1-2)

Contrainte matérielle réelle : hôte Ubuntu 7.2 Go RAM / 4 cœurs, VM Kali fixe à 2.3 Go.
Le cahier des charges (dimensionnement) suppose un total de ~14 Go pour une exécution simultanée de tous
les rôles, non réalisable ici. Le protocole de reproductibilité (protocole de reproductibilité) prévoit déjà la
capture de sessions (PCAP, export Neo4j, journal d'alertes), ce qui permet de découpler
dans le temps la génération d'attaque et l'analyse, sans changer la méthodologie :

- **Phase Attaque** : VM Kali allumée. Stack Docker éteinte ou réduite au strict nécessaire
  (capture réseau). Trafic capturé en PCAP.
- **Phase Analyse** : VM Kali éteinte. Stack Docker complète allumée (Neo4j, analyseur,
  Wazuh, dashboard). Rejeu du PCAP capturé.

## Preuve expérimentale, CVE-2025-49596 (2026-09-03)

**Cible :** `@modelcontextprotocol/inspector@0.13.0`, conteneur `sentinel-target-inspector-vuln`

**Test :** requête `GET /sse` sans aucun en-tête d'autorisation
```
curl -i http://127.0.0.1:6277/sse
```

**Résultat observé :** `HTTP/1.1 500 Internal Server Error` (pas `401 Unauthorized`)

**Logs serveur correspondants :**
```
New SSE connection.
Invalid transport type: undefined
Error in /sse route: Error: Invalid transport type specified
```

**Interprétation :** la requête non authentifiée est acceptée et traitée par la logique
applicative de la route (`createTransport`), l'échec survient uniquement à cause d'un
paramètre `transportType` manquant, pas d'un rejet d'autorisation. Absence confirmée de
middleware d'authentification en amont de la route `/sse`, conforme à la description de
GHSA-7f8r-222p-6f5g (patch 0.14.1 : ajout de `authMiddleware` et
`originValidationMiddleware`).

**Test de contrôle (2026-09-03), version patchée 0.14.1, même requête exacte :**
```
curl -i http://127.0.0.1:6287/sse
```
**Résultat :** `HTTP/1.1 401 Unauthorized`, rejet **avant** tout traitement applicatif :
```json
{"error":"Unauthorized","message":"Authentication required. Use the session token shown in the console when starting the server."}
```

**Conclusion expérimentale :** contraste confirmé entre les deux versions sur un test
identique. La version 0.13.0 traite la requête sans vérification préalable d'autorisation
(échec tardif, `500`) ; la version 0.14.1 la rejette immédiatement (`401`), conformément au
correctif documenté dans GHSA-7f8r-222p-6f5g. Preuve reproductible de la classe
d'attaque "absence d'authentification" (liste des CVE cibles (docs/REFERENCES.md)), première cible du projet validée.

## Bilan, Session du 2026-09-03 (Semaine 1, Jour 2)

**Objectif du jour :** comprendre l'architecture en 5 couches (la conception en 5 couches) + choisir et
commencer à construire la première cible vulnérable. **Atteint et dépassé ✅**
(preuve expérimentale complète avec groupe témoin, alors que seule la construction
était prévue).

**Savoirs (concepts compris) :**
- Architecture en 5 couches : découverte, empreinte protocolaire, détection, inventaire,
  restitution, et le rôle précis de chacune
- Nuance découverte réseau : empreinte comportementale nécessaire plutôt que simple
  scan de ports (MCP n'a pas de convention de port stricte)
- Schéma exact du graphe Neo4j : nœuds `Host, MCPServer, Tool, Agent`, arêtes
  `EXPOSES, INVOKES, RUNS_ON`
- Correction conceptuelle importante : le pattern "confused deputy" (détournement de
  l'autorité de confiance d'un intermédiaire), à ne pas confondre avec une simple réponse
  à une requête non demandée
- CVE-2025-49596 en détail : absence d'authentification entre l'UI et le proxy de MCP
  Inspector (<0.14.1), correctif via `authMiddleware`/`originValidationMiddleware`
- Principe de groupe témoin en méthodologie expérimentale (comparer vulnérable vs
  patché sur un test identique, une seule variable qui change)

**Savoir-faire (actions techniques réalisées) :**
- Construction d'un Dockerfile reproduisant une CVE réelle avec version épinglée
- Lecture et interprétation de logs applicatifs pour diagnostiquer une erreur HTTP 500
- Distinction entre rejet d'autorisation (401, avant traitement) et échec applicatif
  (500, après traitement) comme signal de sécurité
- Exécution de deux conteneurs en parallèle sur le même réseau isolé, ports distincts
- Documentation d'une preuve expérimentale reproductible avec requêtes exactes et logs

## Preuve expérimentale, CVE-2026-49257 (2026-09-08)

**Cible :** `mcp-pinot-server==3.0.1`, conteneur `sentinel-target-pinot-vuln`
**Outil de preuve :** faux serveur Pinot (`sentinel-fake-pinot`), simulant Apache Pinot
sur le port 9000 du réseau Docker isolé `mcp-sentinel-net`

**Chaîne de preuve complète (3 maillons) :**

**Maillon 1, Absence d'authentification (condition nécessaire) :**
Requête `initialize` sans jeton d'authentification → `200 OK`, session créée.
mcp-pinot n'applique aucune vérification d'identité avant d'accorder une session.

**Maillon 2, Exposition de l'ensemble des outils admin :**
Requête `tools/list` avec la session obtenue sans auth → 15 outils exposés dont :
`read_query` (SQL SELECT), `create_schema`, `update_schema`, `create_table_config`,
`update_table_config`, accès administrateur complet à Apache Pinot.

**Maillon 3, Confused deputy confirmé par les logs :**
Requête `tools/call` → `read_query` avec SQL arbitraire, sans authentification :
```
curl -X POST http://127.0.0.1:8080/mcp
  -H "mcp-session-id: <session_obtenue_sans_auth>"
  -d '{"method":"tools/call","params":{"name":"read_query",
       "arguments":{"query":"SELECT * FROM donnees_confidentielles LIMIT 10"}}}'
```
Logs `sentinel-fake-pinot` reçus immédiatement :
```
⚠️  CONFUSED DEPUTY DÉTECTÉ, 2026-09-08T22:38:51
mcp-pinot contacte le serveur Pinot EN SON PROPRE NOM
Méthode : POST
Chemin  : /query/sql
User-Agent: python-requests/2.34.2   ← c'est mcp-pinot lui-même, pas l'attaquant
Corps :
{
    "sql": "SELECT * FROM donnees_confidentielles LIMIT 10",
    "queryOptions": "timeoutMs=60000"
}
```
Réponse retournée à l'attaquant : `[DONNEE_EXFILTREE_VIA_CONFUSED_DEPUTY]`

**Conclusion expérimentale :** La présence de `User-Agent: python-requests/2.34.2`
dans les logs de fake-pinot prouve que c'est mcp-pinot lui-même (bibliothèque Python)
qui a contacté "Pinot", pas l'attaquant directement. L'attaquant a utilisé mcp-pinot
comme intermédiaire de confiance (deputy) pour exécuter du SQL arbitraire avec les
credentials Pinot du serveur, auxquels il n'aurait jamais eu accès directement.
CVE-2026-49257 reproduite dans un environnement contrôlé. CVSS 10.0 justifié.

## Preuve expérimentale, CVE-2025-66414 (2026-09-07)

**Cible :** serveur MCP maison (`server.js`), SDK `@modelcontextprotocol/sdk@1.23.0`
(dernière version avant le correctif 1.24.0), conteneur `sentinel-target-dnsrebind-vuln`

**Test 1, requête `initialize` légitime (sans en-tête Host falsifié) :**
Réponse `200 OK`, session créée normalement, capacités du serveur renvoyées.

**Test 2, même requête exacte, avec `Host: attacker.evil.com` (simulation rebinding
DNS) :** Réponse **strictement identique**, `200 OK`, mêmes capacités, même
`serverInfo`. Le serveur n'a appliqué aucune vérification de l'en-tête `Host`.

**Interprétation :** conforme au comportement documenté par GHSA-w48q-cv73-mx4w -
`StreamableHTTPServerTransport` n'active `enableDnsRebindingProtection` que si le
développeur le configure explicitement, ce qui n'était pas le cas par défaut avant 1.24.0.
Preuve reproductible de la classe d'attaque "rebinding DNS" (liste des CVE cibles (docs/REFERENCES.md)).

**Diagnostic technique intermédiaire (leçon méthodologique) :** confusion initiale entre
un rejet du serveur et une erreur de lecture du client, le serveur répond en flux SSE
(`Content-Type: text/event-stream`), pas en JSON brut ; `python3 -m json.tool` ne peut
pas parser ce format directement, d'où une fausse alerte "Expecting value" au premier
essai. Toujours vérifier `Content-Type` avant de choisir l'outil de lecture.

**À faire (renforcer la preuve)** : test de contrôle avec le SDK ≥1.24.0 et
`enableDnsRebindingProtection` activé, pour observer le rejet attendu (`403`).

## Bilan, Session du 2026-09-01 (Semaine 1, Jour 1)

**Objectif du jour :** connecter le dépôt à GitHub + comprendre le l'état de l'art. **Atteint ✅**

**Savoirs (concepts compris) :**
- Isolation conteneur vs VM et impact sur le budget RAM
- Modèle d'exécution séquentiel Attaque/Analyse, cohérent avec le protocole de
  reproductibilité (protocole de reproductibilité)
- Positionnement scientifique de MCP-SENTINEL : angle réseau/SOC, en aval de la
  littérature applicative existante (Radosevich & Halloran 2025 ; Hasan et al., étude sur
  >1000 serveurs MCP publiés ; Jamshidi et al. ; Bhatt et al. ; MCPSecBench ; MCPThreatHive)
- Vide identifié par la Cloud Security Alliance (mai 2026) dans MITRE ATLAS concernant le
  pivot MCP en architecture multi-agents
- Rôle de STRIDE (38 classes de menaces MCP) et des Top 10 OWASP (LLM / agentique)
- Sens de "et al." (co-auteurs, pas des "alliés")

**Savoir-faire (actions techniques réalisées) :**
- Nettoyage Docker (conteneurs/images/volumes orphelins)
- Désinstallation propre d'une VM VirtualBox (Metasploitable2)
- Arborescence de projet structurée (`docs/`, `targets/`, `analyzer/`)
- `docker compose up -d` (service Neo4j isolé)
- `git init`, premier commit, renommage de branche `master` → `main`
- Connexion dépôt local ↔ GitHub via jeton d'accès personnel (PAT)

## État de l'environnement au 2026-09-01

- Metasploitable2 : désinstallé (VirtualBox)
- Conteneurs Docker de test obsolètes : supprimés (conservé : `excellence-cyber-srv`)
- Espace disque : 244 Go disponibles sur 457 Go
- Squelette `docker-compose.yml` créé : réseau isolé `mcp-sentinel-net` + service Neo4j
  (limite 1 Go RAM)
- **À faire (prochaines étapes)** : sélection/build des serveurs MCP cibles (1 correct +
  2-3 vulnérables reproduisant les CVE du liste des CVE cibles (docs/REFERENCES.md)) ; ajout du service `analyzer` ;
  dimensionnement et ajout de la stack Wazuh (étape séparée, jamais simultanée avec Kali)

## Session du 2026-10-17, Traitement systématique des autocritiques

**Objectif :** transformer les trois limites avouées du README et l'item
« À faire » de CVE-2025-66414 en fonctionnalités développées et testées, afin
de réduire la surface de critique des reviewers. Tout intégré, sans exception.

**Autocritiques traitées :**

1. **Temps réel** → `analyzer/sentinel_live.py` : capture tcpdump en rotation
   (`-G`) avec analyse automatique de chaque fichier clos (`-z` via wrapper
   mono-exécutable, car `tcpdump -z` n'accepte qu'un seul programme). Dégrade
   proprement si scapy absent (le TLS, pur Python, continue). Testé en
   `--dry-run` et en mode handler sur PCAP synthétique.

2. **TLS/chiffré** → `analyzer/tls_metadata.py` : parseur PCAP pur Python
   (struct + hashlib, sans scapy) extrayant SNI + empreinte JA3 des
   ClientHello. Règle `rules/sigma/mcp_tls_observe.yml`. Portée assumée :
   métadonnées, pas contenu. Testé (SNI + JA3 déterministe + chaîne pcap).

3. **MITRE approximatif** → `docs/MITRE_MAPPING.md` : correspondance
   ATT&CK/ATLAS par règle avec niveau de confiance (Fort/Moyen/Faible) +
   namespace interne `mcp-sentinel.mcp00x`. Tags Sigma enrichis (double
   marquage délibéré). L'approximation devient un choix méthodologique tracé.

4. **Test de contrôle CVE-2025-66414 (item « À faire »)** → cible témoin
   `targets/mcp-dnsrebind-patched/` (SDK 1.24.0 + `enableDnsRebindingProtection`
   + `allowedHosts`), service compose `target-dnsrebind-patched` sur le port
   6301. Contraste attendu : `403` sur Host falsifié (vuln : `200`). Clôt la
   preuve par groupe témoin, sur le modèle Inspector 0.13.0 vs 0.14.1.

**Renforcement anti-reviewer (au-delà des limites listées) :**

- **Faux positifs mesurés** : `tests/corpus.py` (corpus étiqueté bénin +
  malveillant) et `tests/validation_detection.py` (matrice de confusion,
  précision/rappel/F1, taux de FP). Score actuel : 1.00 / 1.00 / 1.00, FP 0.00.
- **Suite de tests automatisée** : `pytest -q` → 39 tests, sans scapy ni
  Docker. Refactor clé : import scapy rendu paresseux dans
  `mcp_fingerprint_v3.py`, et extraction d'une source unique de vérité
  `evaluer_requete()` partagée entre le chemin PCAP de production et les tests
  (aucune divergence possible entre code exécuté et code mesuré).

**Vérifications passées :** `pytest -q` (39 OK), `validation_detection.py`
(0 FP / 0 FN), `docker compose config` (valide), YAML des 4 règles Sigma
(valide). Note : `sigma check` et l'exécution Docker/scapy complètes restent à
rejouer sur la machine équipée (sigma-cli/scapy non installés dans cet
environnement de développement).

## Session du 2026-10-24, Missions 2 et 3 : du labo fabriqué au labo réel

**Objectif :** remplacer tout trafic fabriqué par du trafic et des journaux
réels du labo, puis étendre la détection à la révision MCP 2026-07-28, à la
gouvernance et à la publication d'un jeu de données. Exigence : un outil
destiné à des industriels et un article scientifique demandent des données
réelles.

### M2.1, Références vérifiées (2026-10-24)
- Réalisation : CVE-2026-49257 confirmée sur NVD (API), GitHub Advisory,
  OSV et le dépôt startreedata/mcp-pinot. Spécification 2026-07-28 lue et
  consignée dans docs/REFERENCES.md.
- Preuves : GHSA-73cv-556c-w3g6 et PYSEC-2026-410 renvoyés par les API
  GitHub et OSV comme alias du CVE.
- Limites / erreurs corrigées : ces deux identifiants avaient été retirés à
  tort en mission 1 (« introuvables ») ; rétablis. Scores CVSS désormais
  qualifiés (9.4 = CVSS 4.0 GitHub ; 8.1 = CVSS 3.1 NVD, GitHub donne 7.6 en
  4.0 ; 10.0 = CVSS 3.1 GitHub).

### M2.2, PCAP de démonstration réel (2026-10-24)
- Réalisation : capture sans sudo (tcpdump épinglé dans un conteneur attaché
  à l'espace réseau des cibles), client curl réel, vulnérable + témoin.
- Preuves : 160 paquets, 16 flux TCP complets, étiquettes par port client ;
  16/16 flux conformes.
- Limites découvertes : faux positif REBINDING_DNS sur nom DNS interne ;
  tentative bloquée et succès indistincts ; FREQUENCE_ANORMALE sur séquence
  ordinaire ; une capture a démarré trop tard au premier essai (corrigé).

### M2.3, Zeek réel et paquet zeek-mcp-sentinel (2026-10-24)
- Réalisation : paquet zkg ajoutant auth_present, mcp_method_header,
  mcp_name_header, mcp_protocol_version, mcp_method_body à http.log.
- Preuves : Zeek 9.0.0 sur la même capture : standard 8/16, avec paquet
  16/16 (JSON et TSV), alertes par flux identiques à la sonde PCAP ; aucun
  jeton dans les journaux.
- Limites : Zeek ne lit ni le nom d'outil ni la version portés par le corps.

### M3.1 à M3.4, Protocole 2026-07-28, désynchronisation, éphémérité, politique
- Réalisation : cible SDK officiel Python mcp 2.3.0 et cible non conforme
  minimale ; alerte DESYNC_EN_TETE_CORPS (sévérité selon la réponse) ;
  SERVEUR_OBSERVE et durée de vie ; chasse dans des archives Zeek ;
  policy/mcp_autorises.yml et alertes SERVEUR_NON_DECLARE,
  OUTIL_NON_AUTORISE, VERSION_PROTOCOLE_OBSOLETE.
- Preuves : SDK officiel 400/-32020 contre 200 pour la cible non conforme ;
  capture 2026 18/18 (PCAP).
- Défaut majeur trouvé grâce au trafic réel : réponse mcp-pinot découpée en
  3 segments et encodée en chunked, liste des 15 outils perdue par une
  lecture paquet par paquet. Corrigé par réassemblage TCP (segments
  contradictoires conservés tous deux, contre l'évasion de sonde).
- Défaut de sécurité trouvé : XSS stocké possible dans le dashboard (noms
  d'outils issus du trafic insérés sans échappement). Corrigé.

### M3.5, Jeu de données public (2026-10-24)
- Réalisation : datasets/mcp-sentinel-corpus-v1 (3 captures, 40 flux MCP
  étiquetés, journaux Zeek, fiche Datasheets for Datasets, CC BY 4.0).
- Preuves : PCAP 40/40 sans et avec politique ; Zeek 38/40 et 33/40.
- Limites : trafic de laboratoire choisi par nous ; classes équilibrées
  artificiellement ; pas une mesure de performance.
- Erreur évitée : un premier jet de la fiche citait des chiffres de mémoire,
  faux ; recalculés par scripts/evaluer_corpus.py avant commit.

### M3.6, État de l'art (2026-10-24)
- Réalisation : docs/ETAT_DE_L_ART.md, sept sources vérifiées.
- Écart signalé : le guide NSA est daté de mai 2026 (et non juin) d'après la
  presse ; nsa.gov a refusé l'accès automatisé (403) : NON VÉRIFIÉ en source
  primaire. Source ajoutée : arXiv 2609.19091 (Suricata et RITA aveugles au
  trafic MCP dans le banc de l'auteur).

### M2.4, Pipeline de bout en bout réel (2026-10-24)
- Réalisation : `scripts/run_pipeline.sh` exécuté sur les trois captures
  réelles, Neo4j compris, puis dashboard interrogé.
- Preuves : analyse (32, 13 et 18 alertes), peuplement Neo4j (6 serveurs,
  23 outils, 5 agents), rejeu idempotent (nb_observations reste à 1), API
  /api/inventaire avec durée de vie, statut déclaré et désynchronisation ;
  /api/health tout vert.
- Corrections nécessaires découvertes en l'exécutant : le script ne chargeait
  pas `.env` (le peupleur aurait tenté le mot de passe de repli) ; Python
  imposé en dur (`PYTHON=` désormais possible) ; image Neo4j épinglée sur
  5.26.0 alors que le volume avait été écrit par 5.26.31 (rétrogradation
  évitée en épinglant 5.26.31) ; statut « déclaré » absent pour un serveur
  déclaré sans alerte de politique (porté désormais par SERVEUR_OBSERVE).
- Limite : dans le labo, Docker réattribue les mêmes IP à des conteneurs
  différents d'une session à l'autre ; les nœuds Host fusionnent donc des
  cibles distinctes. Artefact de laboratoire, moins probable en production.
- Mot de passe Neo4j non modifié ; procédure de changement documentée dans
  le README (NEO4J_AUTH n'est lu qu'au premier démarrage d'un volume vide).

## Défauts découverts par le trafic réel (synthèse, 2026-10-27)

Ces défauts étaient invisibles avec le PCAP fabriqué de la mission 1. Ils
justifient à eux seuls le passage à des captures réelles, et seront
présentés comme tels dans l'article.

| # | Défaut | Comment il est apparu | Correction | Preuve |
|---|--------|-----------------------|------------|--------|
| 1 | Liste des outils exposés perdue | réponse `tools/list` de mcp-pinot (uvicorn) en 3 segments TCP (270, 6 795 et 5 octets) et en chunked ; lecture paquet par paquet | réassemblage TCP par numéro de séquence + découpage HTTP (Content-Length, chunked, keep-alive) | `tests/test_reassemblage.py` : 15 outils retrouvés |
| 2 | Évasion possible par segments contradictoires | conception du réassemblage : choisir une version des octets recouvrants laisserait l'attaquant choisir ce que voit la sonde (Ptacek et Newsham, 1998) | les deux versions sont conservées et analysées | test `recouvrement_contradictoire_conserve` |
| 3 | XSS stocké dans le dashboard | relecture après ajout de données issues du trafic (noms d'outils, Host) insérées par innerHTML ; vis.js 4.21 rend aussi les infobulles en HTML | fonction `esc()` sur toute donnée dynamique | `dashboard/templates/index.html` |
| 4 | Faux positif REBINDING_DNS | Host égal au nom DNS interne légitime (scénario L08) | noms déclarés dans la politique ; refonte prévue en M4.2 | `tests/fixtures/README.md` |
| 5 | Seuil FREQUENCE_ANORMALE trop bas | 8 requêtes ordinaires en 4 s | calibration prévue en M4.2 | idem |
| 6 | Tentative et succès confondus | Host usurpé : 200 sur la cible vulnérable, 403 sur le témoin, même alerte | champ `resultat` prévu en M4.1 | idem |
| 7 | Capture incomplète | une capture a démarré trop tard (4 connexions manquées) | attente de « listening on » | `scripts/lib_trafic.sh` |
| 8 | Mauvaise version testée | les cibles Inspector lançaient `npx @modelcontextprotocol/inspector`, qui retéléchargeait la dernière version (corrigée) au lieu de la 0.13.0 épinglée | CMD en `mcp-inspector` (binaire épinglé), version certifiée avant capture | logs de démarrage + `npm ls -g` |

### M4.0, Corrections de relecture (2026-10-27)
- Paquet Zeek : option `MCPSentinel::log_tool_name` (T par défaut), champ
  `mcp_tool_name_body` (params.name d'un tools/call, première clé seulement,
  jamais les arguments). Capture 2026 : Zeek passe de 16/18 à 18/18.
- Guide NSA vérifié par AGRO dans le PDF : U/OO/6030316-26, PP-26-1834, mai
  2026, v1.0, avec le SEI de Carnegie Mellon. « NON VÉRIFIÉ » retiré.
- Scanners actifs cités par la NSA vérifiés à leur dépôt. Constat : CyberMCP
  n'est pas un scanner de serveurs MCP mais un serveur MCP de test d'API.
- Ajouts DATASHEET (une seule machine, IP non stables) reportés à la v1.1 du
  corpus (M4.6), pour ne pas modifier la v1 déjà publiée.

### M4.1, Alertes sensibles à la réponse (2026-10-27)
- Réalisation : champ `resultat` (ACCEPTE, REJETE, INCONNU) sur toutes les
  alertes, sévérité par type selon ce que prouve un rejet (docs/SEVERITE.md).
- Preuves : sur le corpus v1, 3 REBINDING_DNS bloqués passent de HAUTE à
  MOYENNE ; tests sur les codes HTTP réels des étiquettes.
- Limites : Zeek ne voit pas une erreur JSON-RPC renvoyée avec un 200 ;
  `isError` volontairement non traité comme un rejet ; aucun rejet
  d'authentification dans le corpus v1 (cas réel attendu en M4.6). Les
  serveurs marqués vulnérables dans la base Neo4j du labo AVANT M4.1 gardent
  leur marque (pas de suppression de données sans accord).

### M4.2, Faux positifs de conception (2026-10-27)
- Réalisation : motif du rebinding, domaines internes et noms courts dans
  la politique ; fréquence par couple client-serveur, seuil calibré et
  configurable, règle partagée par les deux sondes (docs/FAUX_POSITIFS.md).
- Preuves : L08 supprimé avec noms_courts_internes ; 4 -> 0
  FREQUENCE_ANORMALE sur le corpus v1 ; types et conformité inchangés.
- Limites : calibration sur 5 séquences écrites par nous ; option noms
  courts désactivée par défaut, donc L08 reste visible dans la politique
  d'exemple.

### M4.3, Passage à l'échelle et ressources (2026-10-27)
- Réalisation : lecture en flux de la sonde PCAP (PcapReader, réassemblage et
  libération par connexion) ; banc scripts/mesurer_ressources.py (captures
  amplifiées, médiane sur répétitions, mémoire PCAP et Zeek).
- Preuves (docs/PERFORMANCES.md) : à x100, 92 Mo en flux contre 315 Mo pour
  l'ancienne lecture ; débit sonde PCAP environ 3 600 paquets/s, Zeek plus
  rapide (journaux seulement, non comparable à armes égales).
- Limites : mémoire non constante (croît avec le nombre de flux et serveurs
  distincts, pas avec le volume) ; trafic de laboratoire amplifié par copie ;
  machine partagée (ordres de grandeur, pas chiffres absolus).

### M4.7, Protocole de collecte consentie (2026-10-27)
- Réalisation : docs/PROTOCOLE_TRAFIC_CONSENTI.md (objectif, données
  collectées et exclues, pseudonymisation HMAC, durées, diffusion, retrait,
  sécurité, formulaire de consentement en français). Rédaction seule.
- Limites : base légale à faire valider par AGRO (RGPD, code du numérique
  béninois) ; métadonnées potentiellement ré-identifiantes par recoupement,
  d'où arrondi des horodatages et non-publication des données brutes.

### M4.8, Citation et plan d'article (2026-10-27)
- Réalisation : CITATION.cff (fait en M4.0) et docs/PLAN_ARTICLE.md (plan IEEE,
  chaque section reliée aux fichiers et résultats du dépôt). Rédaction de
  l'article non faite (avec AGRO).
- Note : la validation fonctionnelle et l'évaluation sont séparées dans le
  plan, conformément à la consigne d'honnêteté.

### M4.9, Connectivité sortante des serveurs MCP (2026-10-27)
- Réalisation : alerte CONNECTIVITE_SORTANTE_NON_DECLAREE ; champ
  sorties_autorisees dans la politique ; initiateur par SYN (PCAP) et
  id.orig_h (conn.log Zeek) ; règle Sigma, Lucene, relation Neo4j CONTACTE,
  entrée MITRE (mcp009), docs/CONNECTIVITE_SORTANTE.md.
- Preuve : cas réel du corpus (mcp-pinot -> fake-pinot) ; déclaré 0 alerte,
  non déclaré 1 alerte, identique pour les deux sondes.
- Limite : attribution perdue derrière un NAT ou un proxy.

### M4.6 (socle), Robustesse : séquence TCP et identité de serveur (2026-10-28)
- Réalisation : (a) réassemblage TCP par décalage modulo 2^32 (rebouclage des
  numéros de séquence) ; (b) alerte HOTES_MULTIPLES quand un même (IP, port)
  est contacté sous plusieurs identités d'hôte (usurpation Host / rebinding),
  règle Sigma, Lucene, Neo4j, MITRE (mcp010) ; (c) IP fixes 172.20.10.x dans
  docker-compose (clients jetables en 172.20.128.0/17).
- Preuves : test de rebouclage (ISN proche de 2^32) ; HOTES_MULTIPLES levé
  sur les captures réelles où le Host est usurpé, absent sinon ; 116 tests.
- Reste de M4.6 (commit suivant) : rejeu réel de CVE-2025-49596 et corpus v1.1
  régénéré avec les IP fixes.

### M4.6 (fin), Rejeu réel de CVE-2025-49596 et corpus v1.1 (2026-10-28)
- Réalisation : rejeu RÉEL de CVE-2025-49596 (proxy MCP Inspector 0.13.0
  contre 0.14.1), capturé et ajouté au corpus (heritee-inspector-cve-2025-49596,
  8 flux). Corpus régénéré en v1.1 avec les IP fixes ; paquet Zeek étendu à
  mcp_protocol_version_body (version du corps d'un initialize). Toutes les
  captures régénérées, empreintes et DATASHEET v1.1, CHANGELOG.
- Preuves : contraste mesuré vuln 500/404 contre patched 401 ; corpus v1.1
  PCAP 48/48 et Zeek 48/48, avec et sans politique (scripts/evaluer_corpus.py).
- Défaut découvert et corrigé : les Dockerfiles Inspector lançaient
  `npx @modelcontextprotocol/inspector`, qui RETÉLÉCHARGEAIT la dernière
  version (corrigée) au lieu de la 0.13.0 épinglée ; la preuve aurait porté
  sur le mauvais logiciel. CMD corrigé en `mcp-inspector` (binaire épinglé),
  version certifiée (0.13.0 / 0.14.1) avant capture.
- Limite assumée : le champ resultat binaire ne distingue pas le 404
  "session absente" du vuln (traité sans auth) d'un 401 "auth exigée" ; le
  contraste de la CVE est porté par le code HTTP (docs/SEVERITE.md).

### M4.5, Conformité d'implémentations tierces (2026-10-28)
- Réalisation : banc reproductible scripts/tester_conformite.sh (désync
  méthode, désync nom, version absente, server/discover) ; docs/CONFORMITE.md.
- Résultats réels : SDK officiel Python mcp 2.3.0 CONFORME (rejette la
  désync, 400/-32020) ; cible non conforme (nous) NON CONFORME (exécute une
  requête dont l'en-tête Mcp-Name contredit le corps). Détection concordante
  par la sonde (DESYNC_EN_TETE_CORPS sur la capture 2026 du corpus).
- Époque héritée (mcp-pinot, Inspector) : validation en-tête/corps non
  applicable, couverte par d'autres règles.
- Divulgation responsable : aucune implémentation TIERCE n'accepte la
  désync au 2026-10-28 ; rien à divulguer. Procédure notée si un cas futur.
- Travail futur : autres SDK officiels (TS, Go, .NET) via le même banc,
  quand la construction sera possible sans saturer la machine.
- Note d'ordre : committé avant M4.4 (bloqué par un téléchargement externe),
  pour ne rien perdre en cas de coupure ; M4.4 suit.

### M4.4, Évaluation sur trafic négatif tiers (2026-10-28)
- Réalisation : analyse d'une capture tierce bénigne (CTU-Normal-32,
  Stratosphere Lab), antérieure à MCP ; script evaluer_trafic_negatif.py
  (faux positifs bruts + expérience de bruit) ; docs/EVALUATION.md ;
  garde-fou unitaire « zéro faux positif » sur trafic non-MCP forgé.
- Preuves (échantillon de 133 Mo, 276 420 paquets, faute du jeu complet sur
  réseau lent) : expérience 1, 0 serveur MCP et 0 faux positif ; expérience 2,
  flux MCP du corpus noyés dans le fond -> exactement les alertes du corpus
  (AUTH_ABSENTE 23, INVENTAIRE 7, REBINDING 6, DESYNC 4, HOTES_MULTIPLES 4),
  sans classe parasite ni classe manquante.
- Défaut corrigé : la fixture non-MCP était en IP brut (incompatible Ethernet),
  faussant la concaténation ; régénérée en Ethernet, et concatener_en_flux
  refuse désormais des types de lien incompatibles.
- Limite : mesure INDICATIVE sur échantillon ; mesure de référence sur les
  862 Mo à finaliser (téléchargement interrompu par un plantage machine).
  Capture tierce non versionnée (donnees_tierces/, licence Stratosphere).

## Mission 5 (branche mission-5, depuis main 7a5ce16)

### M5.4, Résultat fin (2026-10-28)
- Réalisation : resultat scindé en ACCEPTE / REFUS_AUTH (401,403) / ERREUR
  (autres 4xx,5xx, erreur JSON-RPC) / INCONNU. Table de sévérité à 4 colonnes
  (docs/SEVERITE.md) ; règles Sigma (auth/inventaire remontent ERREUR, pas
  REFUS_AUTH ; attaques remontent ACCEPTE/INCONNU) ; Lucene ; Neo4j (ne marque
  pas vulnérable si REFUS_AUTH, ni attaque bloquée par ERREUR) ; dashboard
  (badge 4 valeurs) ; tests.
- Preuve : Inspector vuln (404) -> ERREUR -> HAUTE ; patched (401) ->
  REFUS_AUTH -> BASSE, désormais distincts. pytest 119, sigma 0 issue.
- Fait AVANT le gel M5.1 (interdit de modifier les règles après le gel).

### M5.1, Séparation dev/test et jeu de test à l'aveugle (2026-10-29)
- Réalisation : corpus v1.1 déclaré jeu de DÉVELOPPEMENT (DATASHEET). Détection
  gelée (étiquette Git gel-detection-m5 sur le commit M5.4). Jeu de test rédigé
  à l'aveugle par un sous-agent SÉPARÉ, sans accès à l'implémentation (prompt,
  scénarios et sortie brute conservés dans datasets/.../test-aveugle/). 10
  scénarios rejoués en trafic réel (scripts/generer_test_aveugle.sh), mesurés
  par les DEUX sondes, tableau attendu/obtenu dans docs/EVALUATION.md partie 1.
- Résultat : 6/6 alertes d'attaque attendues détectées ; PCAP et Zeek
  IDENTIQUES sur les 10 scénarios (validation du choix « une source de règles »).
  Deux sur-alertes vs l'attente « aucune » de l'analyste aveugle : S01 (appel
  non authentifié sur pinot -> AUTH_ABSENTE) et S02 (proxy Inspector hérité
  non déclaré -> SERVEUR_NON_DECLARE). Désaccords de CADRAGE assumés, publiés
  tels quels, pas des bugs de détection.
- DÉFAUT DE DÉTECTION mis au jour par S09 : la 1re passe mettait dans le corps
  un _meta 2026-07-28 contredisant l'en-tête 2025-03-26 ; la sonde fait foi du
  corps et n'a rien dit. Or la spec 2026-07-28 (Server Validation, citée dans
  docs/DESYNC.md) impose de rejeter TOUT en-tête contredisant le corps, sans
  limiter aux en-têtes Mcp-Method/Mcp-Name : verifier_desync aurait dû lever
  DESYNC_EN_TETE_CORPS sur un conflit de VERSION aussi. Angle mort.
  Conduite (consigne superviseur) : score au gel publié tel quel ; correction
  APRÈS le gel (verifier_desync étendu à la version + 3 tests) ; score corrigé
  publié séparément. Source VÉRIFIÉE : la révision 2026-07-28 est publique
  (modelcontextprotocol.io, relue le 2026-10-29) et impose explicitement que
  MCP-Protocol-Version égale le _meta du corps, sinon 400 HeaderMismatch. Un
  rapport antérieur l'avait dite « non vérifiable » : erreur corrigée.
- Correction faite (deux sondes) : verifier_desync compare MCP-Protocol-Version
  au _meta du corps quand les deux sont présents ; le paquet Zeek lit désormais
  la version du _meta (mcp_meta_version_body), même borne de 4 Ko, pour voir le
  conflit aussi (consigne superviseur point 3). Rejeu du jeu aveugle avec le
  code et le paquet corrigés : 17 alertes identiques, AUCUNE régression, PCAP et
  Zeek toujours identiques (le conflit n'était que dans l'artefact de S09).
  Couverture démontrée par 5 tests (3 PCAP, 2 Zeek). pytest 124, sigma propre.
  Note : les journaux Zeek du corpus de développement (datasets/.../zeek/)
  précèdent la colonne mcp_meta_version_body ; le parser gère son absence (aucun
  flux du corpus ne porte de conflit de version), ils restent valides et
  régénérables au besoin.
- Complément S01 (connectivité sortante, point 4 superviseur) : recapture avec
  filtre incluant le port 9000 (scripts/capturer_s01_sortant.sh,
  test-aveugle-S01-sortant.pcap). Aucune branche sortante : mcp-pinot est à
  session et répond 400 "Missing session ID" au tools/call nu, rejet avant
  relais. Le relais confused deputy est déjà capturé dans le corpus
  (heritee-session-pinot.pcap P04/P05, sortie déclarée donc pas d'alerte).
- Source spec VÉRIFIÉE (point 2) : révision 2026-07-28 publique
  (modelcontextprotocol.io, relue le 2026-10-29), REFERENCES.md exact ; un
  rapport antérieur la disait à tort non vérifiable, corrigé.
- Signature (point 1) : aucun texte du dépôt n'est signé ni rédigé au nom d'une
  personne (règle consolidée en mission 6 : aucune signature, nulle part).
- Défauts de script corrigés AVANT la mesure finale : échec curl cassant le
  CSV (un gros téléchargement concurrent affamait la RAM) ; absence d'attente
  de disponibilité des serveurs lents (uvicorn) avant la capture.
- Limites : indépendance PROCÉDURALE (cloisonnement, gel, traces) mais pas
  HUMAINE (l'auteur du test est une IA du même type que le développeur) ; un
  angle mort partagé ne serait pas révélé. L'analyste aveugle n'a pu confirmer
  en ligne que la révision 2025-06-18. Le volet « connectivité sortante » de
  S01 (pinot -> backend 9000) n'a pas été capturé (filtre tcp port 8080).
  Observation : avec une politique n'autorisant que 2026-07-28 / 2025-11-25,
  les cibles d'époque 2025-06-18 lèvent toujours VERSION_PROTOCOLE_OBSOLETE.
- Reste dû par AGRO : un jeu de test MANUEL (scenarios_agro.csv), qui
  apporterait l'indépendance humaine encore absente.

### M5.2, Négatifs difficiles (2026-10-29)
- Réalisation : trois vrais logiciels OSS tiers exécutés localement, parlant
  JSON / JSON-RPC 2.0 en clair sans être MCP : geth v1.13.15 (JSON-RPC 2.0,
  négatif critique car même enveloppe que MCP), rqlite 8.26.7, CouchDB 3.3.3.
  Trafic produit par nous (scripts/capturer_negatif_json.sh), images figées par
  digest, corpus porté en v1.2 (dossier negatifs-difficiles/). Un service à la
  fois, cibles du labo arrêtées, garde-fou mémoire.
- Résultat : ZÉRO faux positif, sur les deux sondes (PCAP et Zeek). Les appels
  eth_* de geth, pourtant JSON-RPC 2.0, ne sont pas pris pour du MCP : la sonde
  discrimine par les méthodes MCP et ses en-têtes, pas par l'enveloppe. Aucune
  correction nécessaire (pas de score avant/après).
- Limites : trafic de labo représentatif mais non exhaustif ; négatifs en
  clair seulement ; un tiers qui réutiliserait par coïncidence un nom de méthode
  MCP resterait un piège non couvert (non observé dans la nature).
- Détail : docs/EVALUATION.md partie 3 ; negatifs-difficiles/README.md.

### M5.6, Débit et architecture (2026-10-29)
- Réalisation : ajout du débit en Mb/s (en plus de paquets/s) au banc des deux
  sondes (scripts/mesurer_ressources.py), table régénérée dans
  docs/PERFORMANCES.md. Nouveau docs/ARCHITECTURE.md : Python = recherche /
  hors-ligne (contenu complet, implémentation de référence), Zeek = voie de
  déploiement (continu, C++, minimisation des données), source de règles unique.
- Mesure (matériel i5-4210M, 7,2 Go) : sonde PCAP ~3,7 k paquets/s et ~5 Mb/s
  à l'échelle ; Zeek ~17 k paquets/s et ~24 Mb/s. Débits = bornes basses
  (captures saturées de MCP). Remplace la mesure du 2026-10-27 (comptes un peu
  plus élevés depuis le corpus v1.1).
- Limite : trafic de labo amplifié par copie ; machine partagée, ordres de
  grandeur à retenir plutôt que chiffres absolus.

### M5.5, Conformité du SDK TypeScript officiel (2026-10-29)
- Réalisation : cible bâtie sur le SDK TypeScript OFFICIEL v2
  (@modelcontextprotocol/server 2.4.0, node 2.1.2), targets/mcp-2026-typescript/,
  soumise au banc scripts/tester_conformite.sh.
- Constat vérifié (inattendu) : le SDK TS stable 2.4.0 NE NÉGOCIE PAS 2026-07-28.
  LATEST_PROTOCOL_VERSION = 2025-11-25 ; SUPPORTED sans 2026-07-28 ;
  DEFAULT_NEGOTIATED = 2025-03-26. Une requête 2026-07-28 est rejetée
  (400, -32000 « Unsupported protocol version »). Le code 2026-07-28 existe mais
  est inactif ; forcer supportedProtocolVersions ne l'active pas (garde version
  future). Donc T1/T2 (désync) ne s'appliquent pas : ce n'est pas « accepte la
  désync », c'est « reste en époque 2025-11-25 à session ».
- Honnêteté source : le README du paquet annonce 2026-07-28, mais la 2.4.0
  négocie 2025-11-25. REFERENCES.md corrigé (mention TS « implémente 2026-07-28 »
  marquée NON VÉRIFIÉE au niveau du comportement). Seul le SDK Python a été vu
  négocier réellement 2026-07-28 (M4.5, CONFORME).
- Divulgation : rien à divulguer comme faille ; l'écart est documentaire et
  public (npm + code). Cas proche suivi en amont (typescript-sdk #2108).
- Cadre communautaire : reporté (mission « si la machine suit »), pour ne pas
  enchaîner un build lourd ; beaucoup de cadres s'appuient sur les SDK officiels
  et hériteraient du même plafond. Licence appsecco/vulnerable-mcp-servers-lab :
  MIT (vérifiée le 2026-10-29).
- Détail : docs/CONFORMITE.md (section SDK TypeScript).

### M5.3, Jeu CTU complet et part de HTTP clair (2026-10-30, EN COURS)
- Téléchargement des 862 Mo repris par boucle curl -C - contrôlée (le serveur
  honore Range ; le --retry-all-errors de curl tronquait, retiré). Reprenable,
  seul, conteneurs arrêtés. wget échouait (code 144) dans cet environnement.
- Mesure de RÉFÉRENCE sur 862 Mo : encore à produire (téléchargement lent).
- Mesure INDICATIVE sur instantané partiel (~42 %, 745 987 paquets, copie figée) :
  part de HTTP clair = 3 181 flux / 39,8 % des octets (TLS 56,8 %, autre 3,5 %) ;
  faux positifs sonde PCAP = 0 serveur MCP, 0 alerte. Donc part en clair
  SUBSTANTIELLE (contrairement à l'échantillon 133 Mo surtout chiffré), et zéro
  faux positif malgré cela.
- À finaliser : PCAP + Zeek sur le fichier complet, part de HTTP clair sur
  l'ensemble. Indicatif tant que les 862 Mo ne sont pas mesurés.

### M5.3 (suite), Mesure de référence sur le jeu CTU complet (2026-10-30)
- Téléchargement COMPLET : 862 264 590 octets (taille exacte), SHA-256
  b4702f50...47dfd6. 1 601 294 paquets, 17 930 flux. wget échouait (code 144) ;
  curl en boucle contrôlée a fini (le --retry-all-errors de curl tronquait).
- Part de HTTP clair (fichier complet) : 7 658 flux / 41,1 % des octets (TLS
  55,8 %). Part substantielle, contrairement à l'échantillon 133 Mo surtout
  chiffré.
- DÉFAUT DE DÉTECTION découvert sur le vrai trafic : la sonde PCAP donne 0 faux
  positif, mais la sonde Zeek en donne 3 (serveur web nordstrom pris pour du MCP,
  2 REBINDING_DNS + 1 SERVEUR_NON_DECLARE). Cause : zeek_parser._est_mcp
  classait MCP dès que l'URI CONTENAIT '/mcp' ; or le site servait
  /mcp/prod/v-432/default/mcpDesktop.css (mcp = segment d'URL fortuit).
- Correction (après mesure) : _est_mcp compare le CHEMIN exact de l'URI aux
  endpoints (/mcp,/sse,/messages), plus le critère méthode JSON-RPC du corps.
  2 tests de non-régression ajoutés. Remesure : Zeek 0 faux positif, PCAP 0,
  les deux sondes concordent. Corpus toujours 48/48 (aucun vrai positif retiré).
  Les deux scores publiés (référence 3, corrigé 0). pytest 126.
- Limite : une seule passe Zeek (paquet) mesurée sur 862 Mo (pas les 3 du script).

## Mission 6 (branche mission-6, depuis main)

### M6.1, Débit réel (2026-10-30)
- Objection : le 24 Mb/s de M5.6 venait de petites captures amplifiées (coût
  fixe dominant). Remesure sur le jeu CTU COMPLET (862 Mo), démarrage Docker
  exclu et passage à vide soustrait, 3 reps médiane (scripts/mesurer_debit_reel.sh).
- Résultat : Zeek environ 180 Mb/s (un run indépendant 231 ; machine partagée,
  variabilité ~30 %), AVEC ou SANS notre paquet. SURCOÛT du paquet nul en débit
  (dans le bruit), +70 Mo de mémoire. Sonde Python environ 11 Mb/s.
- Conclusion : l'argument de déploiement tient (Zeek au-dessus de 100 Mb/s, le
  paquet ne grève pas le débit). PERFORMANCES.md et ARCHITECTURE.md mis à jour ;
  le 24 Mb/s trompeur est explicité et remplacé.
- Piège évité : deux mesures lancées par erreur en parallèle se sont faussées
  (surcoûts incompatibles 1 % vs 44 %) ; mesure refaite seule, reps Python
  serrés (630-652 s) confirmant l'absence de concurrence.

### M6.2, Second trafic tiers jamais vu (2026-10-30)
- Capture Stratosphere CTU-Normal-23 (2017-04-18_win-normal.pcap, 294 700 097
  octets, SHA-256 50ccaa48...90807b, 440 240 paquets ; même source/citation que
  CTU-Normal-32, non redistribuée). Jamais vue ; mesurée UNE fois, détection
  actuelle, sans correction préalable.
- Part de HTTP clair : 556 flux, 6,3 % des octets (92,3 % TLS) : capture plus
  chiffrée que CTU-Normal-32 (41 % clair), noté honnêtement.
- Faux positifs : 0 serveur MCP et 0 alerte, sonde PCAP ET sonde Zeek. La
  correction du faux positif Zeek de M5.3 (chemin /mcp exact) tient sur données
  neuves. Aucune correction nécessaire (pas de second score).
- Détail : docs/EVALUATION.md partie 2 (M6.2).

### M6.3, Négatifs les plus confusables : A2A et LSP (2026-10-31)
- A2A (SDK officiel a2a-sdk 1.3.0, Apache-2.0) et LSP, tous deux JSON-RPC 2.0.
  Trafic authentique rejoué vers un puits HTTP (scripts/capturer_negatif_protocole.sh,
  scripts/sink_jsonrpc.py). Mesuré une fois, sans correction préalable.
- Référence : A2A 0 faux positif (méthodes propres) ; LSP 3 faux positifs sur
  les DEUX sondes (initialize LSP pris pour initialize MCP hérité).
- Correction (après mesure) : discriminateur partagé mcp_common.est_requete_mcp
  -> un initialize n'est MCP que s'il porte params.protocolVersion (LSP ne l'a
  pas). Appliqué aux deux sondes (Zeek via mcp_protocol_version_body). La fixture
  synthétique, dont l'initialize forgé n'avait pas de protocolVersion (irréaliste),
  a été rendue réaliste et régénérée. Tests de non-régression ajoutés.
- Score corrigé : A2A 0, LSP 0, les deux sondes. Corpus de dev toujours 48/48.
  Deux scores publiés (EVALUATION partie 3). Corpus v1.3.

### M6.4, SDK TypeScript : vérification et signalement (2026-10-31)
- Revérifié sur @modelcontextprotocol/server 2.4.0 : LATEST_PROTOCOL_VERSION
  2025-11-25 ; SUPPORTED sans 2026-07-28 ; DEFAULT 2025-03-26 ; code 2026-07-28
  présent dans dist mais inactif ; README annonce « implementing the 2026-07-28
  MCP spec ». Forcer supportedProtocolVersions ne l'active pas.
- Texte d'issue (anglais, courtois, factuel) préparé dans
  docs/SIGNALEMENTS/sdk-typescript-2026-07-28.md, NON publié (AGRO publiera).
  CONFORMITE.md renvoie à ce fichier.

### M6.5, Démonstration en continu, en direct (2026-10-31)
- scripts/demo_continue.sh : Zeek écoute EN DIRECT l'interface de mcp-sentinel-net
  (validé : capture live du trafic inter-conteneurs) ; générateur normal +
  attaques + serveur ÉPHÉMÈRE (apparaît/disparaît) ; boucle pipeline (5 s)
  zeek_parser -> neo4j_peupler ; dashboard Flask ; sans intervention. Run de
  30 min.
- Résultats : alertes live (VERSION 982, AUTH_ABSENTE 284, DESYNC 284, REBINDING
  187, SERVEUR_NON_DECLARE 51, HOTES_MULTIPLES 42) ; état final dashboard 8
  serveurs, 10 critiques, 4 hautes. Preuves dans docs/demo/ (états live JSON/CSV
  des API, latences.csv).
- Latence requête->alerte : médiane ~50 s (10,6 à 92,3 s), CROISSANTE. Cause
  HONNÊTE : la boucle de démo ré-analyse tout le journal Zeek cumulatif à chaque
  cycle (coût croissant), plus le tampon de Zeek en direct. Limite de la BOUCLE
  de démo, pas de la détection ; un déploiement lirait en incrémental. Noté
  comme travail futur.
- Correctif en préparant ce lot : neo4j_peupler.py plantait à l'import
  (NameError), corrigé (commit séparé) ; sans quoi le peuplement du graphe était
  cassé.
- "Captures d'écran" : le dashboard est un gabarit qui charge ses données par
  API ; faute de navigateur sans tête sur la machine, la preuve d'état est en
  JSON/CSV (docs/demo/etat-live-*). Limite assumée.

### M6.6, Version et gel (2026-10-31)
- Rejeu du quickstart depuis un clone propre : pytest 128, corpus 48/48, sigma
  propre (reproductible). Liens REFERENCES.md/ETAT_DE_L_ART.md : 30/31 OK, le PDF
  NSA bot-bloqué (403) mais vérifié dans le PDF par AGRO. ANATOMIE.md à jour.
  DATASHEET portée en v1.3 (négatifs difficiles v1.2/v1.3).
- Nettoyage demandé par AGRO : aucune signature de l'outil nulle part ; les
  trailers Co-Authored-By retirés de l'historique Git (réécriture). Le nom
  d'AGRO (auteur) reste. Deux connecteurs répétitifs variés (style).
- HONNÊTETÉ maintenue : la divulgation que le jeu de test aveugle a été rédigé
  par une IA RESTE (c'est une limite déclarée, pas à cacher dans un article).
  Un jeu de test écrit par un humain reste le travail futur propre.
- GEL du code de détection : tag v0.9-gel-article. Phase suivante = explication
  de l'anatomie puis rédaction de l'article.

### M6.7, Correctifs de pipeline (détection gelée) (2026-11-02)
- Vérif branche : main (origin/main=7da5a42) est ancêtre de mission-6, aucun
  rebase nécessaire. Historique non retouché. sauvegarde-ancien-main laissée.
- Reformulations docs (superviseur) : débit "non mesurable à la précision du
  banc (variabilité ~30 %)" ; LSP transport HTTP artificiel écrit en limite ;
  la limite "test aveugle rédigé par une IA" conservée.
- M6.7.1 lecture INCRÉMENTALE des journaux Zeek dans la boucle de démo (position
  mémorisée, rotation gérée). Run 30 min : latence requête->alerte médiane
  50->28,8 s, max 92->43,7 s, et surtout BORNÉE (plus de croissance). Résiduel
  dominé par le tampon de Zeek en direct, pas par le volume.
- M6.7.2 AGRÉGATION par (serveur, type, fenêtre 60 s) avec compteur, première et
  dernière occurrence (analyzer/agregation.py ; noeud Alerte agrégé dans Neo4j ;
  endpoint dashboard /api/alertes_agregees ; détail brut conservé). Sur la démo :
  2949 alertes brutes -> 83 groupes (environ -97 %). [CHIFFRE FAUX, découvert en
  M9.7 : voir l'entrée « M9.7 chiffre publié faux » plus bas.]
- M6.7.3 test CI important TOUS les modules Python (aurait attrapé le NameError
  de neo4j_peupler).
- Correctif : le script de démo passait un mauvais nom de variable au dashboard
  (LOG_ALERTES_FILE au lieu de LOG_ALERTES_PATH) ; la liste d'alertes du
  dashboard lisait le mauvais journal (vues Neo4j correctes). Corrigé.
- Gel confirmé : tag v0.9.1-gel-article. Détection toujours gelée.

## Mission 7 : évaluation réaliste, comparative et adversariale (2026-11-02)

Branche mission-7. Règle de gel A/B : chaque mesure d'abord sur le code gelé
(v0.9.1, score A), corrections ensuite en v0.9.2 (score B).

### M7.0 Hygiène (commit d70f13d)
- Épinglage exact de sigma-cli==3.1.0 et pysigma-backend-opensearch==2.0.3,
  vérifié par une installation propre dans un venv jetable (sigma check 0 erreur).

### M7.1 Vrais clients MCP (commit 94b12c9)
- Mêmes cibles pilotées par les SDK officiels (TypeScript 1.23.0, Python 2.3.0)
  au lieu de curl. Un vrai client face à un serveur vulnérable déclenche
  AUTH_ABSENTE + INVENTAIRE_OUTILS_EXPOSE + (politique) VERSION_PROTOCOLE_OBSOLETE,
  sur deux implémentations clientes et deux stacks serveur.
- Faux positif REBINDING_DNS sans politique (nom DNS interne, L08), neutralisé
  par la politique. Écart de comptage Zeek pour le client TS (GET SSE séparé).
- Corpus v1.4 (clients-reels/). MCP Inspector CLI 0.14.1 non applicable (pas de
  transport Streamable HTTP, seulement stdio et SSE). Flux d'attaque et révision
  2026-07-28 restent forgés (hors de portée d'un vrai client).

### M7.2 Comparaison (commit 9bd4396)
- Suricata 7.0.7 + ET Open (instantané 2026-11-02, SHA vérifié, 52803 règles) :
  0 alerte sur les 4 captures. ET Open a des règles MCP (CVE-2025-49596, etc.)
  mais elles visent le payload armé d'un produit ; notre corpus rejoue
  l'exposition, pas la chaîne armée.
- Zeek sans notre paquet : perd toutes les alertes de sémantique MCP, ne garde
  que l'enveloppe (REBINDING, SERVEUR_NON_DECLARE, HOTES_MULTIPLES).
- Scanner actif (snyk-agent-scan 0.6.10, ex mcp-scan) : se connecte, énumère
  l'outil ; doit connaître l'URL d'avance, rate l'éphémère. Complémentaire.
- Ramparts (Rust) non compilé : trop lourd en RAM pour la machine (garde-fou).

### M7.3 Éphémérité (commit e6db579)
- Plan pré-enregistré. Ancrage vérifié arXiv:2608.00150 (41,6 % sous 3 jours).
- Simulation seedée des paradigmes : passif continu 95-100 % détectés ; actif
  périodique 50 % (pas court) à 30 % (pas lent), même en connaissant les adresses.

### M7.4 Évasion adversariale (commit 2bddc02)
- 10 techniques réellement envoyées à un serveur du lab. Les deux sondes ont des
  angles morts COMPLÉMENTAIRES ; l'union détecte tools/list sur toutes les
  évasions testées.
- Correction score B (unique modif du code depuis le gel) : extraire_json_rpc
  gère un lot JSON-RPC (évasion batch), en privilégiant tools/list/tools/call.
  Corpus 48/48 inchangé, 2 tests ajoutés.
- Non corrigé, documenté : gzip côté PCAP (Zeek couvre), unicode/dup-key côté
  Zeek (PCAP couvre), big-body côté Zeek (fenêtre, PCAP couvre).

### M7.5 Modèle de menace (commit 3ae7130)
- docs/MODELE_DE_MENACE.md : biens, attaquants, hors-périmètre, et le tableau
  vu/partiel/invisible selon le placement de la sonde (TAP, commuté, est-ouest,
  Kubernetes, conteneurs, trafic local).

### M7.7 Objections restantes (commit 21206bf)
- docs/OBJECTIONS_RESTANTES.md : 13 objections d'un relecteur hostile, classées
  traitable maintenant / plus tard / limite définitive. Limites définitives en
  tête : TLS en clair requis ; hypothèse de placement (trafic local invisible).

### M7.6 Consolidation et release (commit 1ed4ff6)
- EVALUATION.md : convention A/B explicitée, récap de l'unique correction A->B
  (batch), index de la mission 7.
- Tag annoté v0.9.2-gel-article (AGRO pousse). pytest 158, sigma propre,
  corpus 48/48.

## Mission 7-bis : corrections demandées par le superviseur (2026-11-02)

Branche mission-7bis, créée localement depuis la pointe validée de mission-7
(identique à main après la fusion réservée à AGRO). Règle A (code
v0.9.2-gel-article) / B (après correction).

### Erreurs de la mission 7 découvertes et corrigées
- M7.1 affirmait qu'aucun SDK publié ne négociait 2026-07-28. FAUX pour le SDK
  Python 2.3.0 : il la négocie par l'API haut niveau `mcp.Client` (mode auto,
  sonde `server/discover`), alors que `ClientSession.initialize()` est plafonné à
  2025-11-25. Vrai trafic 2026-07-28 capturé et mesuré (commit 855be0e).
- `clients-reels/resultats.csv`, ligne Zeek / client Python handshake / avec
  politique : publiée avec VERSION_PROTOCOLE_OBSOLETE=4 alors que la mesure
  donnait 3. Erreur de recopie, remesurée et corrigée (la table d'EVALUATION
  disait déjà 3).

### 7B.1 Éphémérité : hypothèse et sensibilité
- Hypothèse écrite explicitement : le passif ne voit un serveur que s'il reçoit
  du trafic pendant sa vie.
- Modèle affiné (trafic de Poisson, vies tronquées, phase de scan aléatoire). Un
  premier essai avec phase nulle donnait 0 % à l'actif de pas 2T : artefact,
  corrigé avant publication.
- Résultat : à trafic nul le passif voit 0 %, l'actif 61 % (pas T). Croisement à
  r·T ≈ 2 (pas T) et ≈ 1 (pas 2T). Le résultat M7.3 (95 à 100 %) était le cas
  le plus favorable au passif.

### Incident machine
- 16:12 : kernel panic peu après un `chromium --headless` lancé pour regarder la
  figure (kdump, plusieurs redémarrages). Dmesg lu par AGRO : crash dans
  `__run_timers`, tâche interrompue `VizCompositorTh` (très probablement VS Code,
  pas notre chromium), noyau marqué par les modules VirtualBox, pilote Wi-Fi
  iwlwifi en alerte juste avant. Cause probable : pilote. Dépôt vérifié intact
  (git fsck). Règle adoptée : aucun navigateur sur la machine.

### 7B.2 Évasion : tableau par sonde, priorité à Zeek
- Banc étendu à 3 familles (tools/list, tools/call d'un outil interdit,
  désynchronisation) et 12 techniques (ajout de slash-echappe et
  big-body-params) : 36 envois réels.
- Constat : la variante big-body de M7.4 était REFUSÉE par le serveur (400, clé
  inconnue `_pad`) ; la variante big-body-params (bourrage dans params._meta,
  method après params) est acceptée : l'évasion par gros corps est praticable.
- Score A (v0.9.2) : Zeek 5/10, 5/10, 7/10 ; cas grave : la désynchronisation
  par clé dupliquée était lue par Zeek comme un tools/list anodin.
- Correctif du paquet Zeek (décodage `\/` et `\u00XX`, clé du niveau racine,
  champ `mcp_methode_dupliquee`, tampon gardé jusqu'à la fin du corps) : Zeek
  8/10 dans chaque famille. Reste le gros corps (fenêtre bornée, par conception).
- Découverte en vérifiant la non-régression : les journaux Zeek versionnés du
  corpus dataient de la v1.1 (2026-10-28), antérieurs à l'extraction de
  `mcp_meta_version_body` (M5.1, 2026-10-29). Périmés depuis la mission 5 ;
  verdict non faussé (48/48 avant et après). Régénérés (corpus v1.6). Le README
  du paquet omettait aussi ce champ : corrigé.
- Erreur de rédaction évitée de justesse : un chiffre (120 requêtes) écrit avant
  la mesure ; mesuré 67, corrigé avant commit.
- Débit Zeek non remesuré après le correctif (limite écrite).

### 7B.3 Chiffres manquants (fin)
- Tableau chiffré par outil et par cible (scripts/comparer_outils.py) sur les 48
  flux : Suricata + ET Open 0 VP / 65 FN ; Zeek sans paquet 4 VP / 1 FP / 61 FN ;
  MCP-SENTINEL (PCAP et Zeek + paquet) 65 VP / 1 FP (L08) / 0 FN. Temps et pic
  mémoire relevés (ordres de grandeur).
- snyk-agent-scan 0.6.10, sur un réseau Docker interne sans Internet : `inspect`
  liste l'inventaire complet (1, 2 et 15 outils) mais ne signale pas l'absence
  d'authentification et échoue sur le proxy Inspector ; `scan` exige un compte
  Snyk (SNYK_TOKEN) : l'analyse des descriptions d'outils est en ligne, non
  exécutée (règle « tout reste local »).
- Correction de la synthèse de COMPARAISON.md : elle prêtait au scanner actif la
  détection de l'exposition sans authentification ; mesuré, il ne la signale pas.
- Le redémarrage de 16:12 a vidé /tmp (bac à sable) : installations jetables
  perdues, réinstallées dans mesures/ (conservé au redémarrage).

### 7B.4 Release
- Code de détection modifié en 7-bis (paquet Zeek uniquement) : tag local
  annoté v0.9.3-gel-article (AGRO pousse). EVALUATION (convention A/B 7-bis,
  index) et OBJECTIONS_RESTANTES (gravité et statut explicites pour les 13
  objections ; prémisse fausse de l'objection 4 dite en clair) mis à jour.
- Alignements : 162 tests (README, REPRODUCTIBILITE), corpus v1.6 (README,
  DATASHEET), un tiret cadratin résiduel retiré de EXP_EPHEMERITE.md (texte
  M7.3) ; aucun dans les fichiers versionnés.
- Validation finale : pytest 162, corpus 48/48 PCAP et Zeek avec et sans
  politique, sigma check propre, SHA256SUMS du corpus vérifié.

## Mission 8 : débit, proxy TLS, kit humain, gel définitif (2026-11-03)

Branche mission-8 depuis main (missions 7 et 7-bis fusionnées et poussées par
AGRO).

### M8.0 Formulations (commit ad10245)
- Éphémérité racontée comme une complémentarité (actif : existence ; passif :
  usage et exploitation), seuil r·T de 1 à 2 avec ses conditions, déploiement
  hybride. Comparaison : biais de construction du corpus écrit, « aucun outil
  évalué ne couvre ces classes de risque ».

### M8.1 Débit Zeek après correctif
- Même protocole que M6.1 sur le CTU complet (empreinte vérifiée), navigateur
  fermé. Deux campagnes : l'écart avec/sans paquet change de signe (-2 %, puis
  +5 %), étendues qui se chevauchent : surcoût non mesurable. Environ 210 à
  220 Mb/s. Limite « débit non remesuré » levée.
- Constats non expliqués, écrits tels quels : pic mémoire 108 Mo contre 492 à
  562 Mo en M6.1 (même script, mêmes données) ; passage à vide de 3,5 s dans la
  première campagne (cache froid probable).
- Script : affichage de chaque répétition, option SANS_PYTHON.

### M8.3 Kit pour un jeu de test humain
- docs/KIT_TEST_HUMAIN.md et modèle CSV : même cadre que l'agent aveugle de
  M5.1 (spécification, SEVERITE.md, politique, cibles), 10 scénarios avec la
  même composition imposée, sans assistant d'IA. Procédure de mesure identique
  à M5.1 (gel noté avant remise, rejeu réel, deux sondes, score brut et score
  après analyse des écarts). Biais résiduel dit : la traduction en requêtes est
  faite par quelqu'un qui connaît l'outil ; elle est publiée et relue par le
  volontaire.

### M8.2 TLS et journal de proxy inverse
- Vérifié sur la capture réelle de 7-bis : le client officiel Python
  (révision 2026-07-28) envoie bien Mcp-Method, Mcp-Name et MCP-Protocol-Version
  (un grep de 7-bis les avait manqués par une question de casse).
- nginx 1.27.3 (image figée, 47 Mo) termine le TLS devant target-mcp-2026 ;
  journal JSON minimal (en-têtes Mcp-*, PRÉSENCE de l'authentification, jamais
  sa valeur ni le corps ; vérifié : 0 occurrence du jeton). Nouvelle sonde
  analyzer/proxy_parser.py (règles de mcp_common, code de détection gelé non
  modifié), 10 tests.
- Résultat : devant le proxy, rien (Zeek : ssl.log seul) ; journal du proxy
  juste sur 5/6 scénarios 2026-07-28, seul à voir le rebinding, trompé par la
  désynchronisation, aveugle à l'époque héritée ; derrière le proxy, 7/8 (le
  rebinding échappe, Host réécrit). Objection 1 : limite partielle.
- Constat de déploiement : réécrire le Host neutralise la protection
  anti-rebinding du serveur (Host usurpé accepté, 200) ; c'est au proxy de
  refuser un Host inconnu.
- Mes erreurs pendant ce lot, corrigées : (1) en 7B.3, j'avais supprimé le
  réseau interne m7b3-interne sans en débrancher deux cibles arrêtées, qui ne
  pouvaient plus démarrer : conteneurs recréés (docker compose create
  --force-recreate, aucune donnée) ; (2) premier run du banc vide (proxy mort
  faute de cible), d'où un banc durci (vérifications de démarrage, résolution
  DNS à la requête) ; (3) requêtes construites sans la clé _meta
  clientCapabilities exigée par 2026-07-28 (refus -32602), corrigées ; (4) un
  python -I qui aurait ignoré PYTHONPATH, corrigé avant exécution.
- Exemple Envoy dans DEPLOIEMENT_PROXY.md : NON testé ; la présence
  d'Authorization y repose sur une expression CEL non documentée comme telle.

### M8.4 Clôture et gel définitif
- ANATOMIE (proxy, débit, kit, gel), OBJECTIONS (7 outillée, synthèse après la
  mission 8), EVALUATION (convention A/B de la mission 8 : aucune correction du
  code de détection existant, ajout de la sonde proxy).
- Validation finale : pytest 175, sigma check propre, corpus 48/48 (PCAP et
  Zeek, avec et sans politique), SHA256SUMS du corpus vérifié, aucun tiret
  cadratin dans les fichiers versionnés.
- Tag local annoté posé sous le nom v1.0-article, RENOMMÉ ensuite par AGRO en
  v0.9.4-gel-proxy (la version 1.0.0 est réservée à la fin de la mission 14) et
  poussé. Le « gel définitif » annoncé ici est donc reporté : le code évoluera
  encore jusqu'à la mission 14, toujours avec scores A et B.

## Mission 9 : découverte hybride et visibilité sous chiffrement (2026-11-06 et suivants)

Branche mission-9 depuis main (mission 8 fusionnée et poussée par AGRO ; tag
v1.0-article renommé v0.9.4-gel-proxy). Pilotage : FEUILLE_DE_ROUTE.md (non
versionné).

### M9.0a Renommage du tag (commit dcc7493)

### M9.0b Mémoire de Zeek : écart expliqué, CHIFFRE PUBLIÉ DÉCOUVERT FAUX
- Les pics publiés (M6.1 : 492 à 562 Mo ; M8.1 : 108 Mo) étaient memory.peak du
  CONTENEUR, qui inclut le cache de la capture, facturé au premier lecteur.
  Expérience froid/chaud (scripts/mesurer_memoire_zeek.sh, 12 passages) : pic
  résident du processus Zeek stable à 155-161 Mo ; pic du conteneur de 114 à
  986 Mo selon le cache.
- CHIFFRE PUBLIÉ FAUX : le surcoût mémoire du paquet « environ +70 Mo » (M6.1,
  PERFORMANCES et ARCHITECTURE) était un artefact ; réel environ +1 Mo. Corrigé
  avec scores A et B, ancien chiffre conservé et annoté.
- Protocole corrigé : scripts/mesurer_debit_reel.sh publie le VmHWM du processus
  zeek (même métrique que /usr/bin/time pour la sonde PCAP) ; memory.peak
  reste affiché à titre indicatif. Validé sur un passage (160/161 Mo).
- Effet de bord signalé : la colonne mémoire de COMPARAISON (7B.3) utilise la
  même métrique de conteneur ; annotée (premier lecteur paie aussi le binaire),
  non remesurée.
- Mesure lancée une première fois puis interrompue en fin de séance (fichier
  marqué INCOMPLET), refaite en entier à la séance suivante.

### M9.0c Host inconnu : configuration nginx durcie TESTÉE, défaut du parseur corrigé
- proxy/nginx/nginx-durci.conf : bloc serveur par défaut qui renvoie 421. Banc
  M8.2 rejoué (scripts/banc_proxy.sh, désormais paramétrable). P06 (Host
  usurpé) : 200 en M8.2 -> 421.
- Score A : la tentative bloquée devenait INVISIBLE (proxy_parser ignorait les
  lignes sans upstream_addr ; le segment en clair ne la voit pas). Défaut
  anticipé et confirmé par la mesure avant toute correction.
- Correction (score B) : $server_addr/$server_port journalisés ; requête
  refusée par le proxy rattachée à son écouteur, REBINDING_DNS seul, hors
  agrégats ; 3 tests. Résultat : REBINDING, sévérité MOYENNE (tentative
  bloquée). Non-régression : configuration permissive identique à M8.2.
- DEPLOIEMENT_PROXY.md : le bloc nginx publié est désormais l'extrait EXACT de
  la configuration testée (l'ancien bloc différait du fichier testé et
  contenait un serveur par défaut marqué « non activé »). PLAN_ARTICLE : constat
  ajouté.
- Choix de rattachement (écouteur du proxy) signalé au superviseur comme
  choix à plusieurs options défendables.

### M9.0d Envoy : exemple enfin TESTÉ au même banc, trois défauts corrigés
- Image figée envoyproxy/envoy:v1.34.1 (157 Mo décompressés). Même banc que
  nginx (PROXY=envoy), configurations permissive et durcie (421 sur Host
  inconnu), 8 scénarios, 5 points d'observation.
- Score A (configuration initiale, parseur gelé) : faux positif AUTH_ABSENTE sur
  les clients authentifiés, rebinding P06 INVISIBLE. Trois causes : (1) Envoy
  journalise le Host APRÈS sa réécriture par le routeur ; (2) SNI vide sans
  tls_inspector ; (3) %CEL% sort la chaîne "true", le parseur n'attendait que le
  booléen de nginx.
- Corrections : filtre header_mutation qui recopie le Host reçu (en écrasant
  toute valeur forgée, vérifié dans les deux sens), tls_inspector, et
  _auth_presente dans proxy_parser.py (4 tests). Option --origine ajoutée.
- Score B : identique cellule par cellule à nginx, permissif comme durci.
- Leçon pour le constat de déploiement : avec la configuration initiale et le
  parseur corrigé, le rebinding disparaît EN SILENCE. Une configuration de
  journalisation non testée peut créer un angle mort sans aucun signe visible.
  La remarque de M8.2 sur l'expression CEL est levée (elle fonctionne en v1.34.1).
- Limite : envoy --mode validate plante sur cette version même avec une
  configuration valide ; cause non analysée, seul le démarrage réel fait foi.
  Un seul essai par configuration, une seule version d'Envoy.
- Effet de bord assumé : l'en-tête interne x-mcp-sentinel-host-origine est aussi
  transmis au serveur en amont (il ne contient que le Host, aucun secret).

### M9.1 Sonde active de confirmation
- analyzer/sonde_active.py (bibliothèque standard + PyYAML déjà requis) :
  server/discover, sinon initialize (+ DELETE de la session), métadonnées
  RFC 9728 sur 401/403. Critères de preuve repris du client officiel
  (mcp/client/_probe.py). Classes MCP_CONFIRME, MCP_PROTEGE, NON_MCP,
  INJOIGNABLE, plus INDETERMINE (ajout, à valider) et REFUSE_HORS_PLAGE.
- Garde-fous : désactivée par défaut, plages, débit, plafond par cible, journal
  de chaque requête (heure d'envoi), lecture bornée, anti-SSRF. Deux mutations
  volontaires (plages, SSRF) : chacune fait échouer un test.
- Nouvelle cible targets/mcp-2026-protege (SDK officiel 2.3.0, HTTPS, OAuth,
  aucun jeton valide). PyYAML 6.0.3 ajouté au dossier jetable mesures/py-site
  (même version que l'hôte) pour exécuter la sonde dans un conteneur.
- Sources vérifiées le 2026-11-09 : spécification MCP 2026-07-28 (Authorization,
  Authorization Server Discovery), RFC 9728, RFC 5737.
- Constats : (1) le SDK vérifie l'authentification AVANT le Host, si bien qu'un
  serveur protégé est identifié même par adresse IP, et ses métadonnées révèlent
  son nom interne ; (2) un serveur NON protégé qui filtre le Host reste
  INDETERMINE sans nom connu (mesuré) ; (3) DÉFAUT : la sonde passive s'alertait
  sur notre propre sondage (12 alertes, dont SERVEUR_NON_DECLARE sur un service
  non MCP). Corrigé par adresses_source (scores A et B publiés).
- Mes erreurs pendant le lot : un délimiteur sed mal choisi a interrompu le
  premier passage (corrigé) ; une phrase « PCAP identique » écrite d'après un
  passage antérieur, remesurée sur la capture finale avant publication (12,
  identique) ; une ligne « 0 en-tête d'authentification par construction »
  remplacée par une mesure sur le fil.
- Limites : existence et non usage ; chemin /mcp seul par défaut ;
  MCP_PROTEGE non spécifique ; masquage possible via adresses_source ; une seule
  implémentation serveur ; cadre juridique NON VÉRIFIÉ par un juriste.

### M9.2 Nom du serveur, DNS et registre MCP officiel
- API vérifiée le 2026-11-09 (dépôt modelcontextprotocol/registry :
  /v0.1/servers, limit, cursor, version=latest, metadata.nextCursor). Données
  CC0 (conditions d'utilisation, art. 10). Instantané réduit et compressé
  (gzip reproductible), 60 358 serveurs, SHA-256 publié.
- analyzer/registre_mcp.py : alerte MCP_EXTERNE_UTILISE (SNI et DNS), noms
  exacts, hôtes modèles écartés, liste blanche mcp_externes_autorises ; règle
  Sigma, correspondance T1567 (vérifiée), sévérités à valider (M13.7).
- Mesures : 1 faux positif sur 4 878 noms tiers (gtmetrix.com), 0 sur 1 210 ;
  démonstration dans le labo conforme, confinement vérifié.
- Mes erreurs pendant le lot : (1) un délai maximal de 20 minutes que j'avais
  mis moi-même a coupé le téléchargement après 455 pages ; script rendu
  reprenable, collecte achevée sans retélécharger (instantané non atomique,
  bornes horaires publiées) ; (2) premier essai de démonstration sans effet
  (docker exec sans -i) ; (3) contrôle de fuite d'abord limité à l'IPv4 ; il
  a révélé que la capture contenait des annonces mDNS de la machine hôte ;
  contrôle étendu à toutes les trames émises par le client, journaux publiés
  limités à l'IPv4, aucune donnée de l'hôte publiée ; (4) DNS d'abord vu depuis
  127.0.0.1 (résolveur interne de Docker), remplacé par un DNS du labo pour une
  attribution réaliste ; (5) serveurs dépréciés d'abord ignorés à tort ;
  (6) horodatage numérique au lieu d'ISO 8601, corrigé.
- Pays de destination : NON fait (destinations privées dans le labo, base libre
  non vérifiée).

### M9.3 Inventaire des postes par osquery
- Pack versionné (osquery/mcp_sentinel_pack.conf), parseur
  analyzer/osquery_parser.py, deux événements de graphe dans neo4j_peupler.
  Chemins des clients vérifiés le 2026-11-09 (VS Code : chemin utilisateur
  DÉDUIT du dossier de profil). Contenu des configurations jamais lu.
- Poste simulé (targets/poste-simule : osquery officiel copié dans l'image
  Python du labo, vrais serveurs du SDK officiel, deux leurres).
- Premier passage réel : 4 défauts invisibles aux tests sur données fabriquées
  (JOIN ... IN sans résultat, doublons des enveloppes su/bash, ports invisibles
  sans SYS_PTRACE, osquery qui se trouve lui-même). Corrigés et mesurés à
  nouveau : 5/5 configurations, 3 serveurs, 2/2 ports, 0 leurre.
- Minimisation : la colonne cmdline retirée de la requête des ports ; secrets
  expurgés dans les sorties MCP-SENTINEL (0), présents dans la sortie brute des
  processus d'osquery (comportement de l'agent, documenté).
- Graphe local : trois nœuds erronés du premier passage subsistent ; non
  supprimés sans accord d'AGRO (requête de nettoyage dans le rapport). Montre
  le besoin d'une identité stable de serveur (M9.5).

### M9.4 Pistes expérimentales
- Classifieur interprétable (arbre de profondeur 3, variables de forme du
  conn.log). Sessions MCP chiffrées générées par nous (vrai client officiel,
  trois profils, graines 1, 2, 3) ; négatifs TLS de CTU-Normal-32 et 23.
- Premier résultat trop beau (test 0,90 / 0,986, mieux qu'à l'apprentissage) :
  la règle apprise exploitait la symétrie de l'outil echo de NOTRE générateur.
  Contrôle ajouté après coup et dit comme tel : autre outil, rappel 0,654.
  Piste déclarée non concluante, non intégrée.
- Constat sur M9.1 : l'heuristique « flux >= 30 s » qui propose des candidats à
  la sonde active a un rappel de 0 à 3 % et des centaines de fausses alertes par
  heure. Retrait, déclassement ou réglage : choix à faire valider.
- eBPF : étude écrite (docs/ETUDE_EBPF.md), sources vérifiées, rien implémenté.

### M9.5 Fusion des vues, éphémérité hybride, couverture
- analyzer/fusion.py (règles d'identité écrites, confiance par source,
  corroboration par familles indépendantes, authentification contradictoire
  signalée) ; événement SERVEUR_FUSIONNE dans Neo4j ; 8 tests.
- Mon erreur : la première règle fusionnait les serveurs publics par adresse
  (deux noms du labo sur une même adresse devenus un serveur) ; faux dans la
  réalité (hébergeurs, CDN). Retirée avant publication.
- Démonstration à trois sources sur un serveur réel du poste simulé : un
  serveur, corroboré, relu dans Neo4j.
- Hybride ajouté au simulateur (option, sortie par défaut inchangée) et à
  l'analyse du passage réel (calcul sur le même passage, dit comme tel).
- Tableau final de couverture (docs/COUVERTURE.md), mesuré ou raisonné case
  par case.

### Décisions du superviseur et d'AGRO (point d'étape de la mission 9)
- M9.0c (rattachement au proxy d'une requête qu'il refuse) et classe
  INDETERMINE : validés.
- Filtre de notre propre sondage : l'adresse source seule est usurpable
  (empoisonnement ARP). Désormais, un échange n'est écarté que s'il correspond
  à une ligne du journal de la sonde (adresse ET port source, cible, envoi dans
  une fenêtre de 10 s) ; la sonde journalise son port source ; sans journal,
  rien n'est écarté. Test d'usurpation : l'attaquant reste détecté.
- Heuristique « flux >= 30 s » : retirée des critères par défaut (activable
  explicitement), mesure de son inutilité conservée.
- Registre traité comme donnée NON FIABLE : domaine mixte (nom générique) vu
  par son seul nom = inventaire INFO (MCP_EXTERNE_INVENTAIRE) ; alerte sur
  preuve de chemin (journal de proxy). Le faux positif gtmetrix.com relevait de
  ce cas : avant 1 alerte BASSE, après 0 alerte et 1 inventaire. Prix : 74 % des
  noms du registre n'alertent plus sur leur seul nom.
- Neo4j (décision d'AGRO) : les 3 nœuds erronés du premier passage osquery
  exportés en JSON (mesures/m9.5/neo4j_noeuds_errones_export.json, non
  versionné), puis supprimés par :
  `MATCH (s:MCPServer {ip: '172.20.10.70'}) WHERE s.port IN
  ["stdio:'%mcp-server%'", 'stdio:notes-mcp', 'stdio:agenda-mcp'] DETACH DELETE s`
  (3 supprimés ; restent stdio:meteo-mcp, 8765 et 8766).
- Contrôle des fuites ajouté à la CI (scripts/controle_fuites.py, 4 tests). Son
  premier passage a trouvé une VRAIE FUITE PUBLIÉE : la fixture
  tests/fixtures/negatif_synthetique.pcap (M4.4, commit c6ba8b8) contenait
  l'adresse MAC réelle de la carte Wi-Fi de la machine de développement (Scapy
  la prend par défaut quand la source n'est pas précisée). Fixture réécrite
  (MAC administrée localement, adresses inventées ramenées dans une plage du
  labo), tests inchangés. L'historique Git garde cette MAC (blob 40600193) et un
  fichier __pycache__ retiré le 2026-10-15 qui contient le chemin du dossier
  personnel : seule une réécriture de l'historique et une poussée forcée
  (décision d'AGRO) les effaceraient. Mon erreur : ma première vérification
  locale de l'adresse avait conclu à tort « pas une interface de la machine »
  (commande mal écrite) ; vérifiée correctement ensuite.

### M9.6 (suite, 2026-11-10) : deux défauts trouvés dans NOS outils
- Script d'analyse du banc : la colonne Zeek affichait « non reconnu » pour tous
  les serveurs. Cause : chemin RELATIF passé à `docker run -v`, que Docker prend
  pour un nom de volume et refuse (code 125) ; l'erreur était avalée. Zeek
  n'avait donc jamais tourné. Corrigé (chemins absolus, échec de l'outil rendu
  visible au lieu d'être compté comme un résultat). Leçon : un échec d'outil ne
  doit jamais pouvoir ressembler à un résultat négatif.
- Sonde active (M9.1) : elle concluait NON_MCP dès le premier chemin déclaré
  (« / ») qui répondait sans preuve, sans essayer « /mcp ». Deux serveurs tiers
  (aem-mcp-server, rn-devtools-hub) mal classés : score A publié tel quel.
  Corrigé (NON_MCP seulement après tous les chemins ; INDETERMINE si le plafond
  coupe avant) ; 2 tests. Score B mesuré en rejouant les mêmes serveurs.
- Sonde PCAP (code de détection gelé) : DÉFAUT trouvé grâce aux serveurs tiers.
  Le résultat était attribué par FLUX TCP : avec un vrai client qui garde la
  connexion ouverte (keep-alive), une seule réponse en erreur (405 au GET du
  flux SSE) faisait classer en ERREUR un tools/list réussi du même flux
  (aem-mcp-server : 35 outils servis sans jeton, classé ERREUR). Corrigé :
  appariement de la n-ième réponse à la n-ième requête du flux (HTTP/1.1 sans
  pipelining) ; l'ancien comportement reste en repli. Score A/B : jeux publiés
  (corpus, clients réels, aveugle, négatifs, CTU) IDENTIQUES, corpus 48/48 ; seul
  le trafic keep-alive change (serveurs tiers).
- Erreur de lecture corrigée avant publication : j'avais pris cloakbrowser-mcp
  pour un serveur protégé (client refusé) ; il répond 400 puis 500, sans
  authentification. Et l'« authentification incohérente » de domshell était
  l'artefact par flux ci-dessus : il refuse seulement server/discover (401).

### M9.7 Des alertes aux constats (commit 3de2b92, 2026-11-10 au 2026-11-12)
- Lot du superviseur recopié mot pour mot dans FEUILLE_DE_ROUTE.md, liste de
  contrôle suivie point par point (a à m) dans CLAUDE.md.
- analyzer/constats.py : principe en trois cas, un constat par (serveur,
  problème), sévérité = pire preuve ; lecture des codes HTTP (421 muet sur
  l'authentification ; 400/422 après les barrières, vérifié pour le SDK Python
  seulement). Neo4j, dashboard, agrégation, 13 règles Sigma, Wazuh.
- Erreurs corrigées AVANT publication : un 421 classé « protégé » ; un
  SERVEUR_PROTEGE coexistant avec ACCES_SANS_AUTH ; « 23 alertes pour un
  problème » écrit de mémoire (mesuré : 8) ; serveurs tiers comptés après
  concaténation (8 constats au lieu de 9 : s14 et s25 au même 127.0.0.1:3000) ;
  « la sonde active voit encore l'Inspector » (jamais essayé : retiré) ; « latences
  non touchées » (probablement faux : corrigé) ; prédiction 421 du point j
  (observé : 401).
- Défauts trouvés dans NOS outils : démo (deux, ci-dessous) ; as_labo.py lisait
  sa configuration à l'import (attrapé par le test qui importe tous les modules) ;
  lecture du SNI par scapy impossible hors du port 443 (lecture des octets).
- Neo4j est configuré par défaut pour envoyer des statistiques d'usage à son
  éditeur (son journal l'annonce) ; envoi réel vers Internet NON vérifié. Coupé
  par dbms.usage_report.enabled=false, confirmé par SHOW SETTINGS.
- Quatre postures : fiches analyste et document DPO mis à jour pour les
  constats ; objections 19 à 24 écrites.

### M9.7 CHIFFRE PUBLIÉ FAUX (règle 8) : la démo en continu dupliquait ses événements
- Découvert le 2026-11-10 en mesurant le volume de la démo de 30 minutes : le
  journal cumulatif contenait 5 677 lignes pour 152 événements uniques.
- Cause (script de démo, PAS les sondes) : depuis M6.7.1 (commit 002ea1b), la
  boucle recopiait à chaque cycle le fragment ENTIER dans le journal cumulatif,
  alors que zeek_parser.py AJOUTE au fichier -l sans le vider ; chaque événement
  était recopié à tous les cycles suivants, puis une fois de plus par le passage
  final, qui réanalysait tout le http.log.
- Chiffre publié faux : « 2949 alertes brutes -> 83 groupes (environ -97 %) »
  (docs/demo/README.md, ce journal en M6.7). Le journal brut de M6.7 (non
  versionné) a été écrasé par la démo de M9.7 : vrai nombre NON recalculable.
  Les 83 groupes sont probablement justes (mêmes horodatages, même groupe), leurs
  compteurs sont faux. Correction écrite dans docs/demo/README.md, anciens
  chiffres barrés et gardés.
- Latences : d'abord jugées « non touchées » (elles mesurent la première
  apparition) ; FAUX en pratique, probablement : le fragment cumulé était aussi
  renvoyé en entier à Neo4j à chaque cycle. Médianes : 28,8 s (M6.7), 22,8 s
  (M9.7 avant correction), 9,0 s (après). Lien de cause non démontré.
- Correctif : scripts/lib_demo_pipeline.sh (fragment vidé avant chaque analyse,
  position de lecture mémorisée, passage final limité aux lignes jamais lues) ;
  tests/test_demo_pipeline.py (2 tests, qui ÉCHOUENT sur l'ancien code).
- Deuxième défaut du même script, trouvé en cherchant pourquoi la cible non
  conforme répondait 404 : depuis M6.5, la démo lui demandait l'outil « echo »,
  qu'elle ne possède pas ; elle répondait 404 avant toute désynchronisation, et
  le scénario « serveur éphémère qui accepte une requête contradictoire » ne
  testait donc rien (les sondes classaient, à juste titre, la requête refusée).
  Aucun chiffre publié ne portait sur ce scénario. Corrigé : corps
  « tools/call lire_capteur », comme les requêtes M05 et M06 du corpus.
- Leçon : un journal cumulatif doit être vérifié par un compte d'événements
  UNIQUES avant toute publication de volume.
- Démo refaite avec le script corrigé (2026-11-12, 30 min) : 179 lignes pour 179
  événements uniques ; la désynchronisation est enfin ACCEPTÉE par la cible non
  conforme (22 fois) ; 6 constats, 0 alerte client.
- LIMITE découverte (présente depuis M6.7.1, masquée jusqu'ici par le passage
  final qui réanalysait tout le journal) : en mode direct, chaque fragment de
  5 s est analysé SEUL. Les règles qui raisonnent sur plusieurs requêtes
  (HOTES_MULTIPLES, FREQUENCE_ANORMALE, SERVEUR_NON_DECLARE agrégé) ne voient que
  ce fragment. Mesuré : HOTES_MULTIPLES présent dans le run du 2026-11-10 quand un
  fragment contenait par hasard une requête légitime ET une requête au Host
  usurpé, absent du run du 2026-11-12. Le constat REBINDING_CONFIRME reste ; seul
  l'indice secondaire dépend du hasard. Plus grave en théorie : une rafale coupée
  par une frontière de fragment peut passer sous le seuil de fréquence (aucun
  chiffre publié n'en dépend : la démo ne contient pas de rafale). Correction =
  garder un état entre fragments : choix d'architecture soumis au superviseur
  (objection 20).

## Mission 9-bis : consolidation des constats (2026-11-12 et suivants)

Mission 9 validée par le superviseur (y compris M9.7), fusionnée et poussée par
AGRO. Branche mission-9bis depuis main. Consignes recopiées mot pour mot dans
FEUILLE_DE_ROUTE.md. Décisions : ne plus corriger le français d'AGRO ; pas de
réécriture de l'historique Git (nettoyage par un nouveau dépôt public en Mission
14) ; pays de destination reporté en Mission 12 (M12.4).

### 9B.7 Formulation « poste à vérifier »
- Remplacement dans le code, les règles Sigma, les fiches et le document DPO.
  Pour la désynchronisation, la phrase demandée (« souvent victime d'une page
  piégée ») n'est vraie QUE par un rebinding (règle CORS vérifiée dans la
  spécification Fetch) : formulation adaptée, écart signalé au superviseur.

### 9B.4 Ordre des barrières : un défaut de classement trouvé
- Lecture du code officiel AVANT la mesure : adaptateur Express du SDK TypeScript
  v2 (Host 403, puis lecture du JSON, puis jeton sur la route) ; même ordre en v1
  (commentaire explicite du SDK).
- Mesures : TypeScript v1 1.32.2 et v2 2.4.0, avec et sans jeton exigé, Python
  2.3.0, serveur tiers s03 (relancé sans réseau). Règle 400/422 confirmée pour les
  requêtes lisibles ; JSON illisible : 400 avant le jeton, mais aucun événement.
- DÉFAUT : 403 de Host (TypeScript) lu comme preuve d'authentification : un serveur
  OUVERT pouvait être noté « protégé ». Corrigé (corrélation avec la tentative de
  rebinding de la même requête), 2 tests, scores A et B publiés.
- Mes erreurs : premier passage du banc analysé sans politique (bruit du faux
  positif connu L08 sur les noms courts), refait avec les noms déclarés ; un
  `timeout` sur `docker run` qui n'arrête pas le conteneur (arrêté à la main) ;
  `node_modules` de la nouvelle cible d'abord NON ignoré par Git (corrigé avant
  tout commit) ; un délimiteur de texte qui a interrompu une modification (rien
  d'écrit, refaite).
- Limite de reproductibilité : la cible épingle ses dépendances directes, pas les
  transitives (pas de fichier de verrouillage versionné).

### 9B.5 Identité du serveur
- IDENTITE_SERVEUR (sonde PCAP : nom, version, empreinte des outils ; Zeek :
  empreinte du certificat via ssl.log) ; époques d'identité dans constats.py ;
  inventaire SERVEUR_REMPLACE ; identité enregistrée dans Neo4j (texte JSON).
- Mes erreurs, corrigées avant publication : (1) première version aveugle à
  l'identité de la révision 2026-07-28, portée par _meta et non serverInfo
  (vérifié dans la spécification) ; l'époque du serveur Python recevait le nom du
  serveur suivant ; (2) score A d'abord calculé sans le graphe (outils vides),
  refait avec le même graphe sans les identités.
- Constat honnête : le cas réel s14/s25 n'est PAS séparé (s14 n'annonce rien).
- Mesuré : certificat visible en TLS 1.2, invisible en TLS 1.3.
- Note pour 9B.1 : la capture de MCP Inspector du corpus ne contient aucune
  identité annoncée.

### 9B.2 Fenêtre glissante en direct
- scripts/fragment_glissant.py (recouvrement de 60 s, registre des alertes émises,
  état écrit de façon atomique), branché dans lib_demo_pipeline.sh ; 2 tests ; le
  test de non-duplication de M9.7 adapté (son faux analyseur produit désormais des
  alertes distinctes, comme le vrai).
- Banc de la rafale réelle coupée en deux : A 0 alerte, B 1, aucune recopie.

### 9B.6 Rebinding en HTTPS
- extraire_sni et alertes_sni_rebinding dans mcp_common.py (source unique) ; SNI
  relevé au passage dans la boucle de paquets de la sonde PCAP (pas de seconde
  lecture) et dans ssl.log par Zeek ; constat TENTATIVE_REBINDING ; 6 tests (dont un
  vrai ClientHello du labo en fixture).
- Score A 0, score B 2 (deux sondes) sur la capture HTTPS du point j ; CTU-32 : 0
  (par construction, dit comme tel).

### 9B.3 Constats vers un SIEM
- transitions_constats.py (création, hausse, clôture ; état atomique ; ajout seul),
  branché dans run_pipeline.sh ; 4 tests ; règles Wazuh 100700 à 100705.
- Validation avec le manager seul et wazuh-logtest (consigne) : 16/16 ; mémoire du
  manager 384 Mo (pas d'arrêt nécessaire).
- Mes erreurs sur le banc : trois défauts d'interrogation de wazuh-logtest (socket
  prêt trop tôt, -q muet, session par ligne) ; une écriture du fichier d'événements
  supprimée par un remplacement de texte trop large, rétablie avant le passage.
- Score A/B du volume vu par le SIEM : 1 233 lignes contre 10 (+6 clôtures).

### 9B.1 Version vulnérable connue
- OSV : archives npm et PyPI téléchargées (reprenable, verrou, intégrité vérifiée par
  test du zip après coup : l'archive change souvent côté OSV, une reprise sur une
  archive changée aurait mêlé deux fichiers) ; extrait réduit reproductible ; licences
  et adresses des sources vérifiées à la source primaire.
- versions_vulnerables.py (identification générique, plages SemVer sans dépendance,
  liste explicite des versions PyPI) ; constat VERSION_VULNERABLE_CONNUE ; CVE de
  produit retirées des événements, constats génériques, Sigma (règle nouvelle
  mcp_version_vulnerable) et Neo4j ; tableau de bord ajusté ; 6 tests.
- Mes erreurs, corrigées avant publication : identification d'abord fausse pour s35
  (`comfyui-mcp` pris pour un autre paquet) : les trois correspondances sont
  désormais réunies avant de conclure ; un contrôle de plage d'abord mal écrit (il
  testait « une fiche quelconque » au lieu de « cette fiche »), le calcul était juste.
- Constats : identité déclarative fausse chez 2 serveurs tiers sur 8 ; MCP Inspector
  0.13.0 ne révèle pas sa version ; son /config livre l'environnement sans jeton.

### Clôture de la mission 9-bis (2026-11-13)
- Commits : e9d1040 (9B.7, 9B.4), 377c59d (9B.5), c83287b (9B.2, 9B.6), 26e8dc0 (9B.3),
  ddc1ea9 (9B.1), puis clôture ; tag local v0.9.6.
- Quatre postures : fiches analyste (version vulnérable, serveur remplacé, rebinding
  HTTPS, niveaux Wazuh) et document DPO (événements SIEM, extrait OSV) complétés ;
  modèle de menace complété (fausse identité, changement d'identité, rafale étalée,
  absence de SNI, fichiers d'état) ; objections 25 et 26 écrites.
- Objections : 20, 21, 24 traitées ; 19 limite assumée ; 25, 26 nouvelles.
- pytest 322, Sigma 0 erreur (14 règles), corpus 48/48, non-régression PCAP et Zeek
  identique, contrôle des fuites 0.

## Mission 10 : sécurité de MCP-SENTINEL lui-même (2026-11-13 et suivants)

Mission 9-bis validée par le superviseur, fusionnée et poussée par AGRO. Décisions
recopiées mot pour mot dans FEUILLE_DE_ROUTE.md : formulation de TENTATIVE_DESYNC
validée ; logcollector de Wazuh à mesurer en M11.6 ; identité déclarative à traiter
en M10.6 ; délais (60 s, 24 h) configurables dans la politique, validés en M13.7.

### M10.0 Vérification ponctuelle : route /config de MCP Inspector (point 5)
- Constat de la 9-bis : sur 0.13.0, GET /config livre sans jeton l'environnement du
  proxy (HOME, PATH).
- Vérifié en LECTURE SEULE (GET sans jeton), dans le laboratoire uniquement, le
  2026-11-13 :
  - 0.14.1 (cible du labo) : /config répond 401 « Authentication required » ;
    seul /health est public ({"status":"ok"}).
  - 2.15.0 (dernière version publiée, sortie le 2026-11-12 ; image figée
    targets/mcp-inspector-2.15.0, 314 Mo, scripts d'installation non exécutés) :
    /api/config et /api/health répondent 401 (jeton x-mcp-remote-auth exigé) ;
    /config répond 200 mais c'est la page de l'application, identique à « / »
    (591 octets, aucune variable d'environnement : recherche de HOME, PATH,
    /root, defaultEnvironment, defaultCommand, jeton : 0 occurrence).
- Conclusion : la fuite de /config est COUVERTE par la correction connue (0.14.1,
  CVE-2025-49596) ; aucune divulgation à faire.
- Observé : la 2.15.0 REFUSE d'écouter sur toutes les interfaces sans
  DANGEROUSLY_BIND_ALL_INTERFACES=true (durcissement contre le rebinding). Mon
  premier Dockerfile forçait HOST=0.0.0.0 (recopié de la cible 0.13.0) : retiré,
  le test porte sur la configuration PAR DÉFAUT, sans contournement.

### M10.1 Modèle de menace de l'outil
- docs/MODELE_DE_MENACE_OUTIL.md : 5 attaquants, 16 composants, statut « constaté »,
  « à confirmer » ou « mesuré » pour chaque ligne.
- Constaté par lecture : requêtes Neo4j toutes paramétrées ; yaml.safe_load partout ;
  aucun socket Docker monté ni conteneur privilégié. MAIS : tableau de bord sans
  authentification, sans jeton CSRF, sans en-têtes de sécurité, sans contrôle du Host ;
  actions SOAR par le démon Docker de l'hôte ; adresse et port insérés tels quels dans
  des attributs onclick (piste de XSS stockée) ; vis.js 4.21.0 chargé depuis un CDN
  sans empreinte d'intégrité ; conteneurs sans utilisateur non root ni capacités
  retirées ; Flask épinglé 3.1.0 dans requirements.txt mais 3.0.3 exécuté.
- Outils de la mission (accord d'AGRO) : versions publiées depuis au moins deux
  semaines, dossier jetable mesures/outils-securite/. Mon estimation annoncée
  (« environ 1 Mo ») était fausse : 90 Mo avec les dépendances de pip-audit et
  cyclonedx-bom ; Hypothesis isolé seul (6,7 Mo) pour ne pas remplacer des paquets
  d'Anaconda (conflits de versions signalés par pip).

### M10.2 Durcissement du tableau de bord, et premier volet de l'auto-pentest (M10.6)
- Score A mesuré AVANT toute correction (règle des deux scores) ; puis rejoué avec le
  programme d'attaque complet sur le code d'avant (git archive de 0bf9b5f) : 9/12.
  Score B : 0/12.
- Constat de fond : le tableau de bord, qui écoute sur 127.0.0.1, était exposé au
  rebinding DNS que MCP-SENTINEL détecte chez les autres (T5, T10 : une page piégée
  arrêtait réellement un conteneur du labo).
- Corrections : dashboard/securite.py (Host, session, CSRF, rôles, en-têtes,
  verrouillage, scrypt) ; dashboard/intermediaire_docker.py (seul accès à Docker,
  liste fermée, socket 600) ; script sorti de la page (app.js), plus aucun onclick ;
  vis.js local (SHA-512 vérifiées contre cdnjs) ; validation des entrées ; messages
  génériques ; TLS ; page de connexion ; scripts/gerer_utilisateurs.py ; démo en
  continu adaptée (compte lecteur jetable). Tests : 10 de sécurité, 3 d'injection
  Cypher (16 fonctions de peuplement, valeurs piégées), test d'affichage adapté.
- Mes erreurs, corrigées avant publication : deux défauts du programme d'attaque
  (vérification T7 qui collait le nom piégé dans la requête ; outil piégé attaché à un
  serveur absent) ; T6 d'abord mal prouvé (preuve « > ») ; T3/T4 « protégés » par la
  seule absence de session, d'où l'essai T12 (session de la victime) ; banc qui
  plantait sur l'ancien code (pas de formulaire de connexion) ; test qui cherchait le
  mot « onclick » au lieu d'un attribut ; vérification TLS faussée par ma propre ligne
  de commande (variable perdue dans un sous-shell ; tableau de bord de test resté
  actif, retrouvé par son port et arrêté) ; hachage leurre recalculé à chaque essai.


### Correctif : la CI de GitHub échouait depuis la mission 9 (découvert le 2026-11-14)
- Signalé par AGRO (courriels de GitHub « Run failed »), PAS repéré par moi : je ne
  lançais les tests que dans l'Anaconda local. Toutes les exécutions depuis la clôture
  de la mission 9 (2026-11-12, main et mission-9 ; puis main et mission-9bis le
  2026-11-13) étaient rouges.
- Cause unique : tests/test_imports_tous_modules.py importe scripts/classifieur_tls.py
  (étude M9.4), qui exige NumPy et scikit-learn, absents de requirements.txt. Résultat
  sur GitHub : 1 échec, 292 puis 321 passés. Sigma et contrôle des fuites non atteints
  (étapes suivantes), donc NON vérifiés par la CI pendant cette période.
- Portée (règle 8) : aucun chiffre de détection n'est faux ; mais « pytest 293 / 322
  passés » des missions 9 et 9-bis n'était vrai QUE sur la machine de développement,
  pas dans un environnement propre. Les missions ont été validées sur cette base.
- Correction : requirements-recherche.txt (numpy 1.26.4, scikit-learn 1.4.2, les
  versions qui ont produit les résultats de M9.4), installé par la CI ; l'outil reste
  léger. Écartés : les ajouter à requirements.txt (environ 100 Mo pour chaque
  utilisateur) ; sauter le test en leur absence (cacherait la panne).
- Vérifié dans un conteneur nu python:3.12.11-slim, avec les seuls fichiers du dépôt
  (comme GitHub) : pytest 343 passés (dont l'import du script d'audit de M10.3, alors en
  cours ; 342 sans lui), sigma 0 erreur ; contrôle des fuites sur l'hôte
  (l'image n'a pas git) : 0 fuite, 2 exceptions justifiées. Preuve :
  mesures/m10/ci_locale.txt (non versionné). La CI réelle ne sera verte qu'après la
  poussée par AGRO ; main reste rouge jusqu'à la fusion (ou un report du correctif).
- Correction de méthode : avant chaque commit, reproduire la CI dans ce conteneur nu,
  et après chaque poussée d'AGRO, lire « gh run list ».
- Reste signalé par GitHub : avertissement « Node.js 20 is deprecated » pour
  actions/checkout@v4 et actions/setup-python@v5 (sans effet aujourd'hui) ; à traiter
  en M10.5 avec l'épinglage des actions par empreinte.

### M10.3 Durcissement du déploiement
- Grille d'audit écrite AVANT les corrections (scripts/audit_deploiement.py). Score A
  4/25, score B 24/25 (EVALUATION, section M10.3).
- Neo4j : non root (7474), lecture seule, cap_drop ALL, no-new-privileges, 512
  processus, mot de passe obligatoire. Essais : lecture seule seule -> échec à
  l'écriture de neo4j.conf ; dossiers en mémoire -> JNA refuse un /tmp non exécutable ;
  /tmp exécutable -> démarre (Neo4j jetable) ; sur le vrai volume, /tmp de 64 Mo trop
  petit pour décompresser Neo4j Browser (106 Mo mesurés), « No space left on
  device » puis arrêt du serveur, conteneur relancé en boucle quelques minutes.
  Décision : interface web COUPÉE (l'outil n'utilise que Bolt) plutôt que 106 Mo de
  RAM en plus ou un /tmp disque inscriptible et exécutable qui survit.
- Zeek en direct : root conservé (essai : capture refusée à un compte ordinaire),
  mais sans capacités superflues, lecture seule, plafonds. Alternative setcap soumise
  au superviseur (incompatible avec no-new-privileges).
- Secrets : mots de passe de repli retirés de demo_continue.sh, dashboard/config.py,
  analyzer/neo4j_peupler.py (ma grille ne regardait d'abord que les scripts shell :
  élargie, A remesuré) ; .env.example sans valeur. Sur accord d'AGRO : mot de passe
  Neo4j de la base du labo changé (ALTER USER, ancien refusé vérifié), clé de session
  ajoutée, .env en 600 (ancien .env sauvegardé, ignoré par Git).
- Limites : Neo4j ne lit NEO4J_AUTH qu'à la création du volume (documenté) ; journaux
  Neo4j perdus au redémarrage ; tableau de bord et intermédiaire hors conteneur ;
  cibles et bancs hors périmètre ; audit par motifs. Nombre de fils Bolt (400) lu dans
  le serveur (SHOW SETTINGS), pas cité de mémoire.
- Mon erreur, vue en relisant le diff avant commit : Zeek root SANS capacités ne peut
  plus écrire dans le dossier de journaux de la démo (créé par mktemp, droits 700, à
  l'utilisateur de l'hôte) : la démo en direct aurait tourné sans aucun journal Zeek.
  Corrigé : Zeek reçoit le groupe de l'hôte (--user 0:gid), dossier en 770 ; essai :
  journaux écrits, lisibles par l'hôte.

### M10.4 Fuzzing des parseurs (premier volet) et déni de service par le trafic (M10.6)
- 18 cibles Hypothesis (tests/test_fuzz_parseurs.py). Dix défauts F1 à F10, tous du
  même type : une entrée inattendue lève une exception et ARRÊTE le parseur (détail et
  classement par attaquant : docs/FUZZING.md). Trois sont déclenchables par n'importe
  qui sur le réseau observé (F1, F2, F10 : un seul paquet arrêtait l'analyse de toute
  la capture PCAP) ; deux par un serveur sondé hostile ; cinq par un journal altéré.
- Corrigés, et figés par 14 tests déterministes dont 13 échouent sur le code d'avant
  (04193a7), vérifié en rejouant les tests sur cet arbre.
- Évasion découverte en corrigeant : écarter un corps trop profond aurait laissé
  passer une requête MCP cachée dedans. Vérifié dans le labo : le SDK TypeScript 1.23.0
  EXÉCUTE tools/list et tools/call aux paramètres imbriqués 20 000 fois (le SDK Python
  2.3.0 les refuse). D'où une lecture de secours (méthode seule) ; le nom de l'outil
  n'y est pas identifié (limite, objection à inscrire).
- Score A/B (capture générée par nous, scripts/generer_pcap_dos.py) : sonde PCAP A
  plantage, 0 requête MCP sur 4 ; B 4 sur 4. Zeek A et B 4 sur 4 (le paquet lit le
  texte, il était déjà robuste).
- Mes erreurs : premier banc mal écrit (fixtures pytest placées après les arguments
  générés, quatre cibles non exécutées) ; première capture avec des crochets non
  refermés (JSON invalide, donc sans valeur pour l'évasion) : refaite en JSON valide ;
  durée de la campagne sous-estimée (30 min annoncées, 9 cibles sur 18 en 38 min).
- Dépendance : hypothesis==6.170.14 dans requirements.txt (justification en
  commentaire ; la CI joue le profil ci à chaque poussée).
- Campagne complète : à mesurer (second volet de M10.4).

### Gel du 8 décembre, point 5 : configurations MCP de projet dans l'inventaire osquery (2026-12-03)
- Mesure demandée par le superviseur. Banc jetable (scripts/banc_osquery_projets.sh),
  même requête lue dans le pack pour A et B. A : 4 configurations sur 10 (projets
  trouvés à 1 ou 2 niveaux seulement sous le dossier personnel) ; B : 9 sur 10.
- Mes hypothèses fausses, corrigées par la mesure : je pensais que « % » d'osquery
  entrait dans les dossiers cachés (non) et que « %% » cherchait des fichiers en
  profondeur (non : il ne liste que des dossiers). La candidate récursive a été écartée.
- Durée : une première mesure isolée (2 277 contre 2 167 ms) suggérait « durée
  égale » ; répétée, elle varie de 242 ms à plus de 2 s selon le démarrage à froid.
  Publié en fourchette, avec le régime établi (environ 245 et 290 ms).
- Limites : dossiers cachés, profondeur, macOS et Windows non couverts (non testables
  ici). Positionnement face à arXiv:2605.22333 rédigé (docs/POSITIONNEMENT_2605_22333.md).


### Gel du 8 décembre, points 4, 6 et 7 : référentiels, complémentarité, Fudan (2026-12-03)
- Point 4 : docs/CORRESPONDANCE_OWASP_MCP38.md. Sources primaires : dépôt OWASP du
  MCP Top 10 (2025) ; table 3 de MCP-38 (arXiv:2603.18063, lue sur le PDF ; le reste
  des 49 pages non lu). Les détections rendent visibles 12 des 38 menaces de MCP-38
  (directement ou en partie) et touchent 5 des 10 catégories OWASP (dont MCP09 et
  MCP08) ; les 26 autres menaces portent sur le contenu, hors de portée du réseau.
- Point 6 : docs/COMPLEMENTARITE.md, tableau qualitatif poste, passerelle, réseau,
  sans aucun chiffre comparé (consigne).
- Point 7 : docs/POSITIONNEMENT_2605_22333.md. Article de Fudan lu mot à mot du résumé
  à la section éthique ; fin de la bibliographie par résumé seulement (dit tel quel).
  Différence : mesure ponctuelle de l'OAuth de serveurs PUBLICS, avec tests actifs,
  hors réseaux internes ; nous : surveillance continue et passive d'un réseau interne.
  Deux incohérences relevées dans leur texte (119 serveurs ; 67,5 contre 68,1 %).
- RÈGLE 8 (erreur de ma part, corrigée) : la veille du 2026-12-01 affirmait, d'après
  des résumés tiers, que Cloudflare exige le déchiffrement TLS et un client par poste
  et lit les en-têtes MCP-Protocol-Version, Mcp-Method et Mcp-Name. Les pages primaires
  (lues le 2026-12-03) ne le disent pas. Corrigé dans VEILLE_2026-12.md et dans le
  brouillon du résumé de l'article ; l'affirmation figurait aussi dans le point d'étape
  envoyé au superviseur le 2026-12-01 : à lui signaler.

### M10.5 Chaîne d'approvisionnement (2026-12-01 au 2026-12-08)
- Audit écrit avant les corrections : A 0/10, B 10/10 (docs/CHAINE_APPROVISIONNEMENT.md).
- Flask 3.1.0 -> 3.1.3 : CVE-2026-27205 était ATTEINTE (dashboard/securite.py teste la
  session par « in »). scikit-learn 1.4.2 et diskcache 5.6.3 : risques acceptés, hors de
  l'outil, justifiés et datés (décision du superviseur pour scikit-learn).
- pip-audit affiche chaque avis deux fois : comptes publiés en vulnérabilités UNIQUES.
- Verrou de la CI : quatre échecs de « pip-compile --generate-hashes » (réseau, environ
  175 Ko/s). J'ai insisté trop longtemps sur la même commande ; la résolution seule prend
  une minute. Empreintes lues ensuite dans l'API de PyPI, méthode contrôlée : identique à
  pip-tools sur 17 paquets sur 17. Écart idna 3.20 / 3.21 entre les verrous, corrigé et
  gardé par un test.
- Limite : actions GitHub v7 vérifiées seulement quand la CI de GitHub aura tourné.

### M10.4 Campagne de fuzzing publiée (2026-12-09)
- Feu vert d'AGRO. Campagne complète d'un seul tenant : 4 215 s ; 16 cibles à 10 000 cas
  sans défaut ; 2 cibles Zeek arrêtées au premier cas (F11 : Host booléen dans les
  règles ; F12 : « #separator » sans valeur dans le lecteur TSV). Corrigés, figés par
  deux tests (échouent sur le code d'avant), puis seconde passe de 10 000 cas chacune
  sans défaut (139 s). Total : 180 000 cas sans défaut sur le code final.
- Ce que la statistique d'Hypothesis a révélé : les deux cibles n'ont essayé AUCUN cas
  neuf dans la campagne complète, car un exemple fautif gardé depuis la campagne
  interrompue du 2026-11-14 a été rejoué en premier. Sans lire les statistiques, j'aurais
  annoncé 18 x 10 000 cas : publié tel quel, avec la seconde passe.
- Pendant 7 minutes, une reproduction de la CI a tourné en parallèle (un cœur) : durée
  légèrement majorée, dit dans docs/FUZZING.md.

### Audits et veille du 2026-12-10 (règle 8, deux fois)
- Veille (agent, vérifiée par moi sur GitHub) : MCPHawk (2025), theori-io/aipt-detections
  (octobre 2026) et ThreatDefence/agentic-attack-detections (novembre 2026) reconnaissent
  déjà MCP sur le fil. La revendication « premier capteur passif open source qui reconnaît
  MCP » était FAUSSE telle quelle ; resserrée dans l'introduction (deux époques dont
  2026-07-28, politique déclarative) et ces outils sont cités.
- Ma correction du 2026-12-03 sur Cloudflare était elle-même fausse en partie : le blog
  du 2026-08-14, lu à la source, parle bien de trafic inspecté en TLS et des en-têtes MCP.
  Rétabli dans VEILLE et COMPLEMENTARITE ; à signaler au superviseur.
- Audit attaquant : 16 constats nouveaux ; vérifiés par moi : un paquet JSON-RPC aux
  paramètres de type inattendu fait planter l'analyse PCAP entière (params en liste, nom
  d'outil en liste, test local) ; un serveur inconnu portant un Host déclaré passe pour
  autorisé (politique.py, entree_pour) ; jeton CSRF vide accepté à la connexion
  (dashboard/app.py), qui permet de verrouiller l'administrateur.
- Audit d'expérience utilisateur : le tableau de bord ne lit pas .env (vérifié ; en partie
  causé par mon retrait du mot de passe de repli en M10.3) ; aide intégrée citant des
  fichiers inexistants ; compose qui démarre les cibles vulnérables ; faute de frappe de
  politique acceptée sans message (vérifiés).


### Audit, constat 3 : serveur fantôme portant un Host déclaré (2026-12-11)
- A : à une adresse inconnue (10.9.9.9:6400), « Host: localhost » ou le nom d'un serveur
  déclaré suffisait à passer pour ce serveur. B : SERVEUR_NON_DECLARE dans les deux cas,
  car une entrée avec IP n'est reconnue que par son IP, et localhost n'identifie rien.
- La politique du labo, sans IP pour deux cibles, reposait elle-même sur la faille (un flux
  du corpus, M07, changeait). IP fixes déclarées (172.20.10.41 et .21) : corpus 48/48.
  Quatre tests unitaires consacraient l'ancienne identification ; réécrits.
- Adresse amont fictive des tests du proxy (.40) alignée sur la cible réelle (.41).
- Limite : une entrée SANS IP reste reconnue par son nom, que le client peut imiter.

### Audit, constats 4, 8 et 13 : lecture du transport (2026-12-11)
- Constat 4 : une réponse 100 ou 103 avalait la vraie réponse, 204 et 304 la suivante, et
  la réponse à HEAD décalait l'appariement. B : règles de longueur de la RFC 9112 (6.3).
- Constat 8 : IPv6, fragments IPv4, fins de ligne LF, chunked prioritaire sur
  Content-Length, corps avec BOM, UTF-16/32, gzip ou deflate (borne : 4 Mo).
- Constat 13 : une connexion vue d'un seul côté (ni SYN-ACK ni donnée en retour) est
  plafonnée à MOYENNE et le dit. Conséquence assumée : une capture à routage asymétrique
  est plafonnée aussi. Limite : qui forge les DEUX sens devant la sonde peut encore
  fabriquer un constat.
- TROUVÉ EN CORRIGEANT, absent de l'audit et du fuzzing, présent dans v0.10-article :
  * taille de bloc chunked négative (« -6 ») : BOUCLE INFINIE, un seul message bloquait
    la sonde pour toujours ;
  * bourrage Ethernet des trames courtes pris pour une charge utile : sur une vraie carte
    réseau, l'ACK du serveur pouvait faire perdre sa réponse. Nos captures Docker n'ont
    pas de bourrage : le labo ne pouvait pas le montrer.
- Preuve A/B : nouveaux tests rejoués sur v0.10-article (mesures/m10/regressions_sur_v010.txt) :
  échec ou blocage, sauf cinq cas de contrôle qui passaient déjà. Idem constats 1, 2, 9, 14.
- Restent : fragments IPv6, corps compressé en Brotli.

### Audit, constats 5, 6, 7, 10, 11, 12, 14, 15 et 16 (2026-12-11)
- 7 (Zeek, clés JSON échappées) : capture de 5 connexions (scripts/generer_pcap_cles_echappees.py).
  A : 3 requêtes sur 5 mal lues ou perdues ; B : 5 sur 5, et le leurre (guillemets échappés
  dans une valeur) n'est pas cru. Non-régression : champs MCP identiques sur les 18 captures
  du corpus. Débit non remesuré.
- 6 (mode direct) : Python ne tourne plus en root ; seul tcpdump reçoit les droits et les
  rend (-Z) ; dossier privé ; plus de script généré. NON VÉRIFIÉ en vrai : je n'utilise pas
  sudo, la capture réelle reste à essayer par AGRO.
- 10, 15 : jeton CSRF vide refusé, origine contrôlée, verrouillage par couple (compte,
  adresse), session coupée dès que le compte est supprimé ou son mot de passe changé,
  fenetre=0 sans erreur ; export CSV protégé contre les formules (trouvé en passant).
- 11 : un nom TLS piégé n'arrête plus la tournée ; délai global par requête.
- 12 : valeur nulle tolérée ; deux postes qui revendiquent la même adresse : aucun ne
  l'obtient, l'écart est signalé. Limite : un poste compromis qui revendique une adresse
  que personne d'autre ne revendique reste cru.
- 14 : journaux en 600, secrets d'URL, « -p » et « Bearer » masqués.
- 16 : socket partageable par un groupe ; le Zeek de démonstration ne monte plus le dépôt.
- 5 : limite inhérente au passif, écrite dans docs/MODELE_DE_MENACE.md.
- Fuzzing : deux cibles ajoutées (HTTP assemblé, constats sur journaux altérés). La seconde
  a trouvé aussitôt un défaut : UNE ligne de journal altérée rendait le tableau de bord muet.
  Corrigé (normalisation à l'entrée des constats).

### Audit B, expérience utilisateur (2026-12-11)
- Commande unique `./mcp-sentinel`. Essai sur une copie neuve : installation en 21 s
  (Python 3.14.4, paquets déjà en cache pip : une première installation sera plus longue),
  54 Mo, démonstration correcte. Résolution du verrou vérifiée pour Python 3.10, 3.11 et
  3.13 (sans exécution). `surveiller` non essayé (sudo).
- Le vérificateur de politique a trouvé aussitôt deux erreurs dans NOTRE exemple
  (policy/exemple_entreprise.yml) : `sorties_autorisees` sans `ip`, donc sans effet. Corrigé.
- Les cibles vulnérables ne démarrent plus avec un simple « docker compose up ».
- Aucun débutant réel n'a encore essayé l'outil : la facilité d'usage n'est PAS mesurée.
- Fuzzing, en rejouant la suite : deux défauts de plus (F13 sévérité nulle, F14 code HTTP
  infini « 1e999 ») : une ligne de journal altérée rendait le tableau de bord muet.
  Corrigés ; les deux régressions échouent sur l'ancien code ; 3 000 cas repassés.

### RÈGLE 8 : constat publié FAUX sur le SDK TypeScript (2026-12-11)
- Publié depuis M5.5 : « le SDK TypeScript 2.4.0 ne négocie pas 2026-07-28 ». FAUX. Notre
  cible employait le transport de l'ancienne époque ; le point d'entrée de 2026-07-28 est
  `createMcpHandler`. Cause : deux vérifications (M5.5, M6.4) ont relu les mêmes constantes
  sans chercher un second point d'entrée, alors que le README du paquet affirmait le contraire.
- Refait (2.4.0 et 2.5.0, dans un conteneur jetable) : discover 200 ; désynchronisation de
  méthode, de nom et de version refusées (400, -32020), outil non exécuté.
- Le signalement préparé pour les mainteneurs n'avait pas été publié ; RETIRÉ. Constat annexe 4
  retiré de l'article, section 2 corrigée.
- Au passage : les deux versions EXÉCUTENT un tools/call imbriqué 20 000 fois. L'évasion par
  imbrication n'est donc pas propre à l'ancienne version 1.23.0.

### Remesures (2026-12-11)
- CTU-23 et CTU-32 remesurées en entier : 0 alerte, PCAP et Zeek.
- La sonde PCAP a ralenti de 4 à 11 % après l'audit (docs/EVALUATION.md). Accepté : elle
  sert à l'enquête hors ligne.
- Campagne de fuzzing (2 h 28) : 20 cibles sur 21 sans défaut, un plantage (F15, inatteignable
  sur le code livré). La même cible avait passé 10 000 cas en M10.4 : le hasard ne prouve rien.

### RÈGLE 8 : débit de Zeek publié trop haut (2026-12-11)
- Publié depuis M8.1 : 210 à 220 Mb/s. Le banc empêchait Zeek d'écrire ses journaux et cachait
  l'erreur. Remesuré avec journaux et en ordre tournant : environ 175 Mb/s. Le surcoût du paquet
  reste indiscernable du bruit. Corrigé dans l'article et la documentation.
- Trouvé par hasard, en vérifiant un soupçon de surcoût. Leçon : un banc doit vérifier que le
  programme mesuré a bien fait son travail, et ne jamais cacher ses erreurs.
- Le commit 99367c9 avait un test rouge (empreinte d'un fichier du corpus non refaite) : je
  n'avais relancé qu'une partie des tests avant ce commit. Corrigé.

### Regel et dépôt public (2026-12-11)
- CI GitHub verte sur 61320aa : tag v0.11-article (décision du superviseur).
- Dépôt public préparé à partir d'une copie nettoyée de l'historique. Les numéros de commit
  changent : docs/CORRESPONDANCE_COMMITS.md.
- Limites précisées dans l'article : aucune mesure sur une seconde machine, aucun débutant n'a
  essayé l'outil.

### Changement de nom : MCP-SENTINEL devient MCP-RachiDAR (2026-12-11)
- Décision de l'auteur. Raison : « mcp-sentinel » est déjà porté par de nombreux dépôts GitHub,
  dont un autre outil de sécurité MCP, et se confond avec Microsoft Sentinel. Nouveau nom :
  Rachidi + radar (un radar passif repère sans émettre). Aucune recherche de marque officielle.
- Conservés sous l'ancien nom : ce journal, les captures et résultats bruts, les anciennes
  étiquettes Git, et les objets Docker du laboratoire (ils figurent dans les captures).
- Contrôles : 489 tests, corpus 48/48, journaux Zeek identiques sur 8 captures (ancien et
  nouveau paquet). Règles Wazuh renommées, rejouées ensuite avec wazuh-logtest
  dans un manager jetable : 16 sur 16 (docs/wazuh_m10/). Aucun agent réel essayé.

## 2026-12-15 : lancement par une icône, et démarrage du tableau de bord trop lent

Demande d'AGRO : plus aucune commande à retenir. Ajout de `./mcp-rachidar icone` (installe un
lanceur dans le menu des applications, norme freedesktop), `lancer` (ce que fait le
double-clic : démarre le tableau de bord en arrière-plan s'il ne tourne pas, puis ouvre le
navigateur ; au tout premier lancement, ouvre un terminal pour créer le compte
administrateur, seule étape où un mot de passe est tapé) et `arreter` (n'arrête que le
processus lancé par l'icône : le PID enregistré est vérifié dans /proc avant tout signal).

Défaut découvert en essayant pour de vrai : le tableau de bord mettait environ 50 s à
répondre. Mesure `python -X importtime` : l'importation de la bibliothèque neo4j coûtait
27 s sur 36 s (machine du laboratoire, mémoire chargée ; durée variable selon le cache
disque, non remesurée à froid). Correction : la bibliothèque n'est importée que si la base
répond (test réseau d'une demi-seconde). Importation de app.py après correction : 0,45 s
(cache chaud, une seule mesure). Les tests unitaires ne pouvaient pas voir ce défaut : ils
remplacent neo4j_driver. Leçon : toute fonction destinée à un débutant s'essaie en vrai.

Limite : l'icône n'est testée que sur Ubuntu avec GNOME (Wayland). Rien pour Windows ou
macOS. Le dossier « Bureau » de cette machine est le dossier personnel : l'icône va donc
dans le menu des applications (à épingler dans la barre), pas sur le bureau.

## Mission 11 : utilisable sans commande, et attaqué de trois côtés (2026-12-15 et 2026-12-16)

### Pourquoi
L'auteur n'avait jamais vu l'interface et ne l'a pas aimée : trop de commandes, un refus de
connexion affiché en JSON brut sur fond noir, rien pour un mot de passe oublié. Il a demandé que
tout se fasse par clic et que l'outil résiste à des attaques web, réseau et HUMAINES. Trois
essais d'intrusion ont été menés sur l'outil lui-même, par des agents d'IA, contre le laboratoire
seulement. Chaque constat retenu a été revérifié avant correction.

### Ce qui a changé
- **Interface** : neuf onglets, tout par boutons (analyser une capture déposée, voir l'exemple,
  écrire la politique par formulaire, régler, gérer les comptes), six thèmes.
- **Connexion** : erreur sous le champ, volontairement vague ; « Mot de passe oublié ? » avec code
  affiché sur l'écran de la machine, ou code de secours. La page de connexion était inutilisable
  dans un vrai navigateur : `Referrer-Policy: no-referrer` faisait envoyer `Origin: null`, que
  notre propre contrôle refusait. Les tests ne pouvaient pas le voir.
- **Web (W1 à W18)** : essais ralentis et non bloqués, sessions côté serveur, journal de sécurité
  scellé, cellules de tableur neutralisées, port vérifié avant d'ouvrir le navigateur. W10 : le
  serveur fourni avec Flask gardait sans limite un visiteur muet ; `dashboard/serveur.py` pose un
  délai, un plafond de 64 connexions et sort la poignée de main TLS du guichet d'entrée.
  waitress écarté : une dépendance de plus, sans TLS.
- **Réseau (L1 à L20)** : docs/BANC_EVASION.md. Principe : la sonde ne se tait jamais ; si quelque
  chose l'empêche de lire, elle le dit (TENTATIVE_EVASION, ACCES_RESULTAT_NON_VU,
  SURVEILLANCE_INTERROMPUE).
- **Humain (H1 à H25)** : docs/MODELE_DE_MENACE_OUTIL.md. Changements de politique affichés,
  décisions « normal chez nous » limitées dans le temps et relues par une seconde personne si elles
  sont graves, pseudonymes pour le rôle lecteur, motif et mot de passe pour les gestes lourds.

### Cinq défauts trouvés en corrigeant
1. **Capture en direct (H8)** : chaque fichier de 30 s était analysé seul. Une rafale coupée en
   deux passait sous le seuil, et une réponse arrivée dans le fichier suivant laissait la requête
   « sans réponse ». Chaque fichier est désormais relu avec le précédent, et seul le nouveau est
   écrit. Prix : chaque paquet est analysé deux fois. Essayé avec un faux tcpdump, PAS encore sur
   une vraie carte réseau.
2. **Faux positif créé par une correction de la veille** : la règle « TCP sans SYN » accusait une
   machine qui se parle à elle-même. Corrigé.
3. **Nos tests écrivaient dans les vrais dossiers** (`policy/`, `logs/`) : une politique d'essai
   et des dépôts d'essai y sont restés. Contenu vérifié, déplacé sans rien effacer dans
   `mesures/m11/debris_tests_2026-12-16/`. Un garde-fou fait maintenant échouer la suite si un
   test touche ces dossiers.
4. **Quatre fausses alertes sur du trafic TIERS** (CTU-Normal-32), causées par la correction L2 :
   un poste Windows répète un octet nul déjà reçu pour garder sa connexion ouverte ; la règle n'en
   tolérait qu'un. Seule la remesure sur une capture tierce l'a montré, pas nos tests. Règle
   redéfinie (octet nul, dernière position, répétition permise) ; elle signale en plus un cas qui
   passait en silence, le remplacement du seul dernier octet d'une requête.
5. **Premier lancement sur une installation neuve** : sans dossier `logs/`, la page plantait APRÈS
   avoir créé le compte, sans montrer le code de secours. Trouvé par l'essai complet dans une copie.

### Nouveau constat (H9)
AUTORISATION_PARTAGEE (MOYENNE) : une ligne de politique sans port, ou reconnue par un nom, couvre
plusieurs serveurs. Le second profitait en silence de la confiance accordée au premier.

### Surveillance en direct par un bouton
Avant, il fallait un terminal et `sudo`. La page lance maintenant la même commande, et c'est la
fenêtre du système (`pkexec`) qui demande le mot de passe : l'outil ne le voit jamais, et seul tcpdump
reçoit des droits, rendus aussitôt (`-Z`). Écarté : donner une fois pour toutes le droit de capture à
tcpdump (`setcap`), car tous les comptes de la machine pourraient alors écouter. Deux défauts corrigés
au passage : un Ctrl-C pendant une analyse perdait le fichier en cours sans le dire ; annuler le mot
de passe aurait vidé les résultats précédents.

### Mot de passe oublié : l'écran seul ne suffit plus
L'auteur a jugé dangereux d'afficher un code et le nom d'utilisateur à l'écran. Il avait raison : une
personne passant devant un ordinateur laissé ouvert pouvait prendre le compte en trente secondes. Notre
argument (« elle possède déjà les fichiers ») était vrai pour un expert dans un terminal, pas pour un
passant. Le code ne s'affiche maintenant qu'après le mot de passe de l'ordinateur, demandé par le système
(`pkexec`). Reste vrai : qui contrôle la session ET sait modifier les fichiers de l'outil peut se
donner un compte ; verrouiller son écran reste nécessaire. Un compte système non administrateur ne
peut pas passer par là : il lui reste le code de secours. Fenêtre réelle non essayée par l'assistant.

### Choix : journal de la sonde active non signé (H4)
Le rapport proposait de le signer. Écarté : la personne visée (un administrateur malveillant) peut
lire la clé. Le nombre d'échanges écartés s'affiche donc dans le bandeau, avec les adresses.

### Limites
- Aucun VRAI navigateur lancé par l'assistant (arrêt brutal de la machine le 2026-11-02) : l'interface
  est essayée dans un navigateur simulé (jsdom), sans rendu visuel. Fenêtre du code à l'écran
  (zenity) non essayée de bout en bout.
- Zeek avec `-C` ignore les sommes de contrôle : une fausse réponse à somme fausse est crue. En
  production, retirer `-C` si la carte fournit des sommes justes.
- Une réponse forgée COMPLÈTE et bien numérotée reste indiscernable d'une vraie, pour toute sonde
  passive. Zeek ne lit que les 4 096 premiers octets d'un corps ; la sonde PCAP garde 16 Mo par sens.
- Trafic UDP interne ignoré ; initiateur d'une connexion sans SYN deviné.
- Une lenteur étalée sur plus de deux fichiers échappe à la fenêtre glissante. Les seuils sont publics :
  un agent qui reste juste en dessous ne lève pas FREQUENCE_ANORMALE.
- Un visiteur qui envoie le corps de sa demande octet par octet garde une des 64 places.
- La clé d'accueil du premier lancement est visible un instant dans la liste des processus.
- Table d'homoglyphes courte (grec, cyrillique, quelques signes) ; pas de table Unicode complète.
- Décisions humaines sans effet sur le SIEM (voulu) ; fichier modifiable par le compte système de
  l'outil ; avec un seul compte, il n'y a pas de seconde personne.
- Un octet nul isolé, à la dernière position, est pris pour un maintien TCP. Dans un corps UTF-16 il
  pourrait être un vrai octet ; ce jeu de caractères est déjà signalé comme inhabituel.
- Mises à jour de l'outil non signées.
- Surveillance en direct : les journaux grossissent sans limite ; pour une surveillance permanente, Zeek
  reste conseillé. Une machine ordinaire ne voit que son propre trafic.

## Audit avant publication (2026-12-19)

### Pourquoi
L'auteur veut publier (Zenodo pour la version citable, puis des billets de blog) et a demandé un
audit complet : secrets, reproduction des CVE, qualité, chiffres de l'article, fichiers de
publication.

### Constats
- Copie publiable (historique nettoyé) : contrôle maison propre ; gitleaks 8.28.0 (image figée par
  empreinte, sans réseau) : 2 alertes, toutes deux fausses (identifiant fictif de règle Sigma ; clé
  Sec-WebSocket-Key, publique par nature). Captures du corpus : adresses du labo seulement, MAC
  administrées localement (Docker).
- Les trois CVE se reproduisent (`scripts/reproduire_cve.sh`, 6 vérifications sur 6). Écart de
  documentation : l'Inspector vulnérable répond 200 avec une commande valable, 500 sans (REFERENCES).
- Cibles du labo : images de base figées par empreinte ; verrous npm recopiés des images TESTÉES
  (et non résolus à neuf) ; une cible reconstruite avec son verrou reproduit toujours la CVE. Limite :
  dépendances indirectes des installations `npm -g` et `pip` d'un paquet non figées.
- Article : Anuguthala (IJAIDR, mai 2026) lu en entier. Cadre très proche par l'intention (Zeek passif,
  osquery, registre), mais couche réseau sur métadonnées seulement, code non publié. La revendication
  devient « first open-source and reproducible passive sensor that reads MCP messages on the wire ».
  Phrase Cloudflare nuancée (blocage sur les chemins gérés seulement). Phrase Wazuh précisée (hors
  ligne, aucun déploiement réel).
- Limite non levée : aucun détecteur de code mort n'a été passé (installation non faite).

### Campagne de fuzzing complète (2026-12-19)

Demandée par AGRO le 2026-12-16. 26 cibles x 10 000 cas, d'un seul tenant, 14 h 45 à 16 h 28 UTC
(6 124 s), code de détection de f61781d. Résultat : 260 000 cas, AUCUN défaut, donc rien à
corriger. Machine partagée pendant la campagne (tests ordinaires, gitleaks, reproduction des CVE,
réécriture de l'article) : la durée n'est pas une mesure de performance. Plus rapide que la
campagne du 2026-12-11 (21 cibles, 8 894 s) malgré 5 cibles de plus : cause non étudiée (charge
de la machine différente). Limite inchangée : fuzzing par propriétés non guidé par la couverture.
Article : section 9 corrigée (la phrase « the full campaign has not been repeated » était devenue
fausse), anglais et français.

### Publication sur Zenodo (2026-12-20)

AGRO a rendu public AGRO-Rachidi/MCP-RachiDAR (l'archive reste privée), branché Zenodo, puis créé la
release v0.12-article sur 8c98c16 (CI verte). DOI de la version : 10.5281/zenodo.25451805 ; DOI de toutes les versions :
10.5281/zenodo.25451804. Fiche Zenodo vérifiée par son API : titre, auteur « AGRO, Tchêgoun Rachidi », affiliation,
version 0.12.0, date 2026-12-20, Apache-2.0, accès ouvert, archive de 3,1 Mo. DOI ajouté ensuite au
README (badge du DOI de toutes les versions), à CITATION.cff et à la section Availability de
l'article. Limite connue : l'archive déposée ne contient pas son propre DOI (normal : il est
attribué après le dépôt).
Article déposé par AGRO comme prépublication (CC BY 4.0) : DOI 10.5281/zenodo.25453887 (toutes versions :
10.5281/zenodo.25453886). Vérifié par l'API : PDF identique à celui préparé (md5 4935ebda...),
relation « isSupplementedBy » vers le logiciel. Défaut cosmétique : mots-clés saisis en un seul
champ, à séparer par AGRO (modification des métadonnées, sans nouvelle version). DOI de l'article
ajouté aux README et à CITATION.cff ; .zenodo.json relie les PROCHAINES versions du logiciel à
l'article (la v0.12-article déjà déposée n'a pas ce lien inverse).
ORCID d'AGRO (0009-0000-4594-1734) vérifié (clé de contrôle et fiche publique : AGRO / Tchêgoun Rachidi), ajouté à
CITATION.cff, .zenodo.json (prochaines versions) et aux README. Les deux fiches Zenodo déjà
publiées ne l'ont pas encore : AGRO l'ajoute par « Edit » sur chacune (métadonnées seules).

