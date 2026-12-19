# Reproductibilité et artefacts

Ce document situe MCP-RachiDAR par rapport au standard d'évaluation d'artefacts
le plus courant en informatique, l'ACM Artifact Review and Badging
(https://www.acm.org/publications/policies/artifact-review-badging/), qui définit
les badges Artifacts Available, Functional, Reusable et Results Reproduced. Le
but : qu'un relecteur sache en un coup d'oeil ce qui est fourni, ce qui tourne,
et ce qui reste à faire pour une publication. Nous décrivons l'état réel, sans
survendre.

IMPORTANT : ces badges sont DÉCERNÉS par un comité d'évaluation d'artefacts
APRÈS un rejeu indépendant. Ce document ne REVENDIQUE aucun badge : il décrit ce
que le projet PRÉPARE en vue de les VISER. Les intitulés ci-dessous sont donc à
lire comme « préparé pour / visé », jamais comme « obtenu ».

## Available, visé (artefact disponible et archivé)

- Le code, les règles Sigma, la politique, les scripts, le corpus de
  développement (captures, étiquettes, empreintes SHA-256) et la documentation
  sont dans ce dépôt, sous licence (voir LICENSE).
- Les captures TIERCES (CTU-Normal-32 et -23) ne sont PAS redistribuées : seuls
  le script de téléchargement (empreinte SHA-256, reprenable) et les résultats
  le sont, pour respecter la licence Stratosphere.
- RESTE À FAIRE pour le badge formel : déposer une version figée du dépôt et du
  corpus dans une archive à DOI (Zenodo ou figshare). Action réservée à AGRO.

## Functional, visé (l'artefact tourne et ses résultats se vérifient)

- Prise en main courte (README, section « Reproduire en 6 commandes ») : clone,
  environnement virtuel, `pip install --require-hashes -r requirements-ci.lock` (M10.5),
  `pytest -q`, `evaluer_corpus.py`
  (48/48 flux, PCAP et Zeek, avec et sans politique), `sigma check` (0 erreur).
- Images Docker FIGÉES par version et par digest (neo4j, zeek, node, python,
  alpine, curl) : voir README et DATASHEET.
- Déterminisme : captures versionnées, horodatages fixes dans les fixtures
  forgées, empreintes SHA-256 vérifiées par `tests/test_corpus.py`.
- Rejeu vérifié depuis un clone propre (M6.6).

## Reusable, visé (documenté pour être adapté)

- Documentation : README, `docs/ANATOMIE.md` (de bout en bout), `docs/ARCHITECTURE.md`
  (deux sondes, voie de déploiement), `docs/EVALUATION.md` (trois évaluations),
  `docs/CONFORMITE.md`, `docs/PERFORMANCES.md`, `docs/SEVERITE.md`, fiche
  `DATASHEET.md` au format « Datasheets for Datasets » (Gebru et al., 2021).
- Source de règles unique (`analyzer/mcp_common.py`) partagée par les deux
  sondes : adapter une règle se fait à un seul endroit.
- Extensible : politique déclarative (`policy/mcp_autorises.yml`),
  `scripts/tester_conformite.sh` pour d'autres SDK, `scripts/capturer_negatif_*`
  pour d'autres négatifs.

## Results Reproduced, visé (résultats reproductibles)

- Validation fonctionnelle : 48/48 flux recalculables (`evaluer_corpus.py`).
- Évaluations : trafic tiers (CTU, `evaluer_trafic_negatif.py` et
  `mesurer_http_clair.py`), négatifs difficiles, test à l'aveugle gelé,
  démonstration en continu (`demo_continue.sh`) : chaque chiffre est rejouable
  avec les scripts cités dans `docs/EVALUATION.md` et `docs/demo/`.

## Limites assumées (honnêteté)

- Trafic de LABORATOIRE : il ne reproduit ni le volume ni le bruit d'un réseau
  d'entreprise. Les mesures de débit sont des bornes basses sur un matériel
  ancien.
- TLS : sans point de déchiffrement, ni en-têtes ni corps ne sont visibles.
- Le jeu de test à l'aveugle a été rédigé par un agent d'IA du même type que le
  développeur : l'indépendance est procédurale, pas humaine (menace à la
  validité, voir `docs/EVALUATION.md`). Un jeu écrit par un humain reste à faire.
- Le DOI d'archive (Available formel) reste à créer.
- Cibles du laboratoire (audit du 2026-12-19) : les images de base sont figées par empreinte et les
  trois cibles Node construites depuis un package.json ont un verrou npm (`npm ci`). Restent NON
  figées les dépendances indirectes des cibles installées par `npm install -g` (MCP Inspector) ou
  `pip install` d'un seul paquet (mcp-pinot, SDK Python) : une reconstruction future pourrait tirer
  d'autres versions de ces dépendances. Les versions du composant vulnérable lui-même sont figées.
  Vérification rapide après reconstruction : `bash scripts/reproduire_cve.sh`.

- Numéros de commit cités dans la documentation : docs/CORRESPONDANCE_COMMITS.md.
