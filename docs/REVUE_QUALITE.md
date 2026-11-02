# Revue qualité de bout en bout

Revue menée dans la posture d'un relecteur exigeant (type IEEE/ISO/artefact ACM)
sur l'ensemble du dépôt, après le gel du code de détection (tag
v0.9.1-gel-article). Principe : le CODE DE DÉTECTION est gelé, donc un défaut qui
le toucherait serait relevé en « travail futur », pas corrigé ; la prose, la
cohérence, la documentation et l'outillage non critique sont corrigés.

## Méthode

Analyse systématique : recherche de traces d'IA et de rédaction mécanique
(tirets cadratins, mots-tics FR/EN, triades, formules), de TODO/FIXME, et
d'incohérences (comptes de tests, versions, affirmations contre code). Lecture
critique des documents de tête. Vérification des faits (nombre de règles Sigma,
de types d'alerte). Recherche en ligne de standards officiels applicables.

## Constats et corrections

1. Rédaction mécanique / traces d'IA : aucun tiret cadratin, aucun mot-tic
   (delve, robuste, en somme, moreover...), aucun TODO résiduel. Deux
   connecteurs répétés (« par ailleurs ») avaient été variés auparavant. La
   prose était déjà sobre ; rien de lourd à retirer.
   CORRIGÉ en amont ; confirmé propre ici.

2. Incohérences de chiffres (README) : « pytest (83 tests) » et « 124 tests »
   alors que la suite est à 153 ; version du corpus annoncée « v1.1 » et « v1.2 »
   alors qu'elle est en v1.3.
   CORRIGÉ : README mis à 153 tests et à la v1.3 (avec mention de ce que v1.2 et
   v1.3 ont ajouté).

3. Documentation de sévérité incomplète : docs/SEVERITE.md documentait 8 des 10
   types d'alerte ; CONNECTIVITE_SORTANTE_NON_DECLAREE et HOTES_MULTIPLES
   manquaient.
   CORRIGÉ : ajout d'une sous-section « sévérité fixe » (CONNECTIVITE_SORTANTE =
   HAUTE, HOTES_MULTIPLES = MOYENNE) avec la justification (ces deux-là ne
   dépendent pas d'une réponse serveur, donc hors table modulée par le résultat).
   Les 10 types sont désormais documentés.

4. Reproductibilité : il manquait une déclaration explicite pour un relecteur.
   AJOUTÉ : docs/REPRODUCTIBILITE.md, aligné sur les badges d'artefact ACM
   (Available / Functional / Reusable / Results Reproduced), avec l'état réel et
   les limites.

## Observations retenues mais NON modifiées (et pourquoi)

- Deux mécanismes de sévérité : la table `SEVERITES` (mcp_common) couvre 8 types
  modulés par le résultat ; les 2 autres fixent leur sévérité à l'émission. Ce
  n'est pas un défaut ; c'est maintenant documenté (point 3). Code de détection
  gelé : non modifié.
- requirements.txt : scapy/neo4j/flask/docker sont épinglés exactement, mais
  sigma-cli et pysigma-backend sont en « >= ». Pour viser les badges
  Available/Reusable, un épinglage exact serait préférable. NON changé ici
  (modifier sans rejouer une installation propre risquerait de casser le
  quickstart) : RECOMMANDÉ comme amélioration, à tester par AGRO.
- Comptes de tests historiques dans docs/JOURNAL.md (119, 124, 126, 128...) :
  ce sont des instantanés PAR MISSION, horodatés. Les réécrire falsifierait le
  journal. LAISSÉS tels quels (le journal est un registre, pas un état courant).

## Recherche en ligne (sources officielles)

- ACM Artifact Review and Badging : standard appliqué via docs/REPRODUCTIBILITE.md.
  Enseignement actionnable : archiver le dépôt et le corpus sous un DOI (Zenodo)
  pour le badge Available formel (action AGRO).
- MITRE ATLAS : un cas d'étude sur l'empoisonnement d'outils MCP distants est
  mentionné par des sources secondaires (identifiant « AML.CS0054 »). La page
  officielle correspondante n'a PAS pu être confirmée (404 à l'URL testée) :
  nous ne l'avons donc PAS citée (honnêteté). docs/MITRE_MAPPING.md conserve ses
  correspondances existantes, vérifiées.
- OWASP MCP Top 10 (2026) : déjà référencé (MCP09 Shadow MCP Servers) ; cohérent
  avec l'édition courante.

## Vérification après revue

pytest 153, sigma check propre, corpus 48/48 (PCAP et Zeek), zéro tiret cadratin,
arbre de travail propre. Aucune modification du code de détection gelé.

## Limites résiduelles (un relecteur en trouvera toujours)

Trafic de laboratoire ; contenu chiffré invisible sans point de déchiffrement ;
jeu de test à l'aveugle rédigé par une IA (indépendance procédurale, pas
humaine) ; DOI d'archive à créer ; épinglage exact de deux dépendances à
finaliser ; latence du pipeline en direct d'environ 29 s (tampon de Zeek).
Ces points sont écrits noir sur blanc dans les documents concernés.
