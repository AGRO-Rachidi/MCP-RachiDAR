# Plan d'article (format IEEE)

Statut : PLAN SEULEMENT. La rédaction se fera avec AGRO. Pour chaque
section : ce qu'elle doit établir, et les fichiers et résultats du dépôt qui
la nourrissent. Règle de rédaction : séparer partout VALIDATION
FONCTIONNELLE (trafic de laboratoire, conformité aux règles) et ÉVALUATION
(trafic tiers, faux positifs, ressources).

Titre de travail : « Passive Network Detection and Governance of Vulnerable
and Shadow MCP Servers for Resource-Constrained SOCs ».

## I. Introduction
- Établir : les agents IA atteignent les systèmes internes via MCP ; le SOC
  n'a ni le code ni l'agent, seulement le réseau ; aucun outil ouvert passif.
- Contributions (une phrase et un artefact chacune) : sondes passives PCAP
  et Zeek ; paquet Zeek ; règles des deux époques du protocole ; détection de
  la désynchronisation en-tête/corps ; politique déclarative ; corpus public.
- Sources : README.md, docs/ETAT_DE_L_ART.md (section 3).

- Mission 9 : déploiement HYBRIDE (passif, sonde active en lecture seule, agent
  de poste, noms publics contre le registre MCP officiel) et fusion des vues ;
  tableau de couverture par situation (docs/COUVERTURE.md). Formuler comme une
  architecture de découverte complète, chaque source ayant ses angles morts
  mesurés.

## II. État de l'art
- Établir : approches existantes (passerelle cloud, scanners actifs,
  apprentissage sur descriptions, mesures Internet) et leur angle mort.
- Positionnement : COMPLÉMENT passif aux scanners actifs recommandés par la
  NSA, pas une approche recommandée par elle.
- Sources : docs/ETAT_DE_L_ART.md (tableau comparatif, sections 1.1 à 1.8),
  docs/REFERENCES.md.

## III. Modèle de menace
- Établir : attaquant réseau interne ou page web malveillante ; serveurs
  MCP mal configurés, vulnérables, non conformes ou non déclarés ; défenseur
  passif, sans agent, éventuellement sans déchiffrement TLS.
- Classes : absence d'authentification (CVE-2025-49596), rebinding DNS
  (CVE-2025-66414), confused deputy (CVE-2026-49257), désynchronisation
  (révision 2026-07-28), serveurs fantômes (OWASP MCP09), connectivité
  sortante non régulée (catégorie de la NSA, page 14).
- Sources : docs/REFERENCES.md, docs/MITRE_MAPPING.md, docs/DESYNC.md.

## IV. Architecture
- Établir : cinq couches ; source unique des règles ; deux sondes réseau, plus
  une sonde « journal de proxy inverse » pour le TLS terminé (M8.2) ; graphe ;
  dashboard ; minimisation des données (aucun secret, aucun argument ; le proxy
  ne note que la PRÉSENCE de l'authentification).
- Sources : README.md, analyzer/mcp_common.py, zeek-mcp-sentinel/README.md,
  docs/ZEEK.md, policy/mcp_autorises.yml, analyzer/proxy_parser.py,
  docs/DEPLOIEMENT_PROXY.md.
- Couche de CONSTATS (M9.7), contribution à énoncer comme un PRINCIPE de
  présentation, appliqué à tous les types : (1) faiblesse confirmée du serveur =
  constat grave rattaché au SERVEUR ; (2) intention malveillante évidente même
  refusée = alerte modérée rattachée au poste CLIENT, serveur noté sain ;
  (3) comportement normal du protocole = aucune alerte (inventaire INFO). Un
  constat par (serveur, problème), preuves rattachées, sévérité = pire preuve
  (tools/call > tools/list > initialize). Lecture des codes HTTP : 401/403
  barrière, 421 Host refusé (muet sur l'authentification), 400/422 refus du
  contenu donc après les barrières (vérifié pour le SDK Python seulement).
  Événements bruts conservés. Montrer le tableau de classement (généré depuis
  le code) avec les scores A et B ; dire que les sévérités sont des choix de
  conception non validés par des analystes (M13.7). Exemple d'ouverture : le
  parcours OAuth d'un client officiel contre un serveur protégé produisait une
  alerte (score A : 1) et n'en produit plus (score B : 0).
- Sources : analyzer/constats.py, docs/SEVERITE.md (section M9.7),
  scripts/tableau_principe.py, docs/oauth_m9_7/, docs/ECRIRE_SA_POLITIQUE.md.

## V. Méthodologie
- Établir : labo isolé, cibles vulnérables et témoins corrigés, capture sans
  privilège, vérité terrain indépendante (port source TCP), deux colonnes
  d'attendu (avec et sans politique), versions et images figées.
- Sources : scripts/lib_trafic.sh, scripts/generer_trafic_*.sh,
  scripts/comparer_attendu_obtenu.py, datasets/mcp-sentinel-corpus-v1/DATASHEET.md.

## VI. Validation fonctionnelle (trafic de laboratoire)
- Établir : conformité flux par flux ; apport du paquet Zeek (8/16 contre
  16/16, puis 18/18 avec le nom d'outil) ; contraste vulnérable / témoin ;
  sévérité selon la réponse ; défauts trouvés grâce au trafic réel.
- Sources : scripts/evaluer_corpus.py (PCAP 40/40 ; Zeek 38/40 et 33/40),
  docs/ZEEK.md, docs/SEVERITE.md, docs/FAUX_POSITIFS.md, tests/fixtures/README.md,
  docs/JOURNAL.md (« Défauts découverts par le trafic réel »).

## VII. Évaluation
- Établir : faux positifs sur trafic tiers antérieur à MCP ; stabilité de
  la détection noyée dans du bruit tiers ; ressources (débit, mémoire).
- Trafic de VRAIS clients officiels (TS, Python) et non plus forgé : détection
  à partir du trafic réel sur le fil (M7.1).
- Comparaison à d'autres approches (Suricata + ET Open, Zeek sans notre paquet,
  scanner MCP actif) : complémentarité, pas redondance (M7.2, 7B.3). Formulation
  imposée : « aucun outil évalué ne couvre ces classes de risque », JAMAIS « nous
  surpassons X ». Dire explicitement que le corpus a été construit autour de nos
  classes d'alerte : le 0/65 de Suricata est attendu par construction.
- Éphémérité : récit de COMPLÉMENTARITÉ. L'actif voit l'existence (y compris des
  serveurs inactifs) ; le passif voit l'usage, les appelants, les outils appelés
  et l'exploitation elle-même (une attaque produit du trafic). Donner le seuil observé en simulation : le passif voit plus de serveurs que l'actif au-delà d'environ r·T = 2 (scan au pas T) ou r·T = 1 (scan au pas 2T), r·T étant le nombre moyen de requêtes reçues pendant une vie moyenne ; conditions : durées de vie exponentielles, trafic de Poisson, scanner connaissant toutes les adresses, échelle de temps du labo.
  Validation avec de vrais conteneurs (accord serveur par serveur). Recommandation
  finale : déploiement hybride (M7.3, 7B.1).
- Robustesse adversariale : banc d'évasion, angles morts complémentaires des
  deux sondes, union couvrante, une correction A->B (M7.4).
- Sources : docs/EVALUATION.md (M4.4, parties 4 et 5), docs/PERFORMANCES.md
  (M4.3), docs/COMPARAISON.md, docs/EXP_EPHEMERITE.md, docs/BANC_EVASION.md.

- Mission 9 : couverture par situation (docs/COUVERTURE.md) ; sonde active
  (HTTPS protégé identifié sans contournement, limite sans nom mesurée) ;
  registre (1 faux positif sur 4 878 noms tiers, sans doute sous-estimé :
  trafic de 2017) ; éphémérité hybride (domine à tout trafic ; fantôme 61,3 %
  au pas T) ; fusion à trois sources. Résultat NÉGATIF à publier : classifieur de
  forme du trafic chiffré, biais du générateur démontré (docs/CLASSIFIEUR_TLS.md).

## VIII. Conformité d'implémentations tierces
- Établir : quelles implémentations rejettent la désynchronisation, exigent
  MCP-Protocol-Version, exposent server/discover ; justesse des sondes sur
  chacune.
- Mission 9 (M9.6) : serveurs MCP tiers du registre, écrits par d'autres,
  pilotés par le client officiel (docs/SERVEURS_TIERS.md).
- Sources : docs/CONFORMITE.md (M4.5). Tout cas « à divulguer » reste hors
  de l'article tant que la divulgation responsable n'est pas close.

## IX. Menaces à la validité
- Interne : trafic de laboratoire écrit par nous ; attendus dérivés des
  règles ; calibration sur 5 séquences.
- Externe : une seule machine ; captures courtes ; trafic tiers négatif
  seulement (pas de MCP tiers réel avant la collecte consentie).
- Construction : contenu invisible sans TLS déchiffré ; version du LOGICIEL
  serveur non détectée ; identité de serveur par (IP, port).
- Constat de déploiement à énoncer (M8.2, M9.0) : un proxy inverse qui réécrit
  le Host vers le nom interne NEUTRALISE la protection du serveur contre le
  rebinding DNS (Host usurpé accepté, 200, mesuré). Parade testée : le proxy
  refuse lui-même tout Host inconnu (nginx, bloc serveur par défaut, 421 ; Envoy,
  hôte virtuel par défaut en réponse directe 421) ; la tentative reste détectée
  par le journal du proxy après correction du parseur (scores A et B,
  docs/EVALUATION.md partie 6 et M9.0d, docs/DEPLOIEMENT_PROXY.md).
- Corollaire mesuré (M9.0d) : la JOURNALISATION elle-même peut effacer
  l'attaque. Envoy journalise le Host après réécriture : sans précaution, le
  rebinding disparaît du journal en silence. Une configuration de sonde non
  testée est un angle mort potentiel, d'où la règle « aucune configuration
  publiée sans test ».
- Placement de la sonde (TAP/miroir, commuté, est-ouest, Kubernetes, local) :
  ce qui est vu / partiel / invisible (docs/MODELE_DE_MENACE.md).
- Liste assumée des objections d'un relecteur hostile, classées par traitabilité
  (docs/OBJECTIONS_RESTANTES.md) : TLS en clair requis et hypothèse de placement
  sont les deux limites définitives à énoncer en tête.
- Sources : DATASHEET.md (limites), docs/PROPOSITION_EVALUATION.md,
  docs/SEVERITE.md, docs/FAUX_POSITIFS.md, docs/MODELE_DE_MENACE.md,
  docs/OBJECTIONS_RESTANTES.md.

## X. Éthique
- Établir : labo isolé ; aucune cible externe ; minimisation dans le
  paquet Zeek ; divulgation responsable ; collecte consentie encadrée.
- Sources : docs/PROTOCOLE_TRAFIC_CONSENTI.md, docs/CONFORMITE.md (section
  divulgation), CLAUDE.md (règles de périmètre, non publié).

## XI. Conclusion et travaux futurs
- Collecte consentie et baseline ; connectivité sortante ; déchiffrement
  TLS en coupure ; extraction de la version du protocole portée par le corps
  côté Zeek.
- Disponibilité : dépôt (Apache-2.0), corpus (CC BY 4.0), CITATION.cff ; DOI
  Zenodo à la publication.
