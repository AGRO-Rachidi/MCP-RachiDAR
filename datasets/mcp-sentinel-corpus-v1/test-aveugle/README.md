# Jeu de test à l'aveugle (tenu à l'écart)

Ce dossier est le jeu de test de GÉNÉRALISATION de MCP-SENTINEL. Il est séparé
du corpus de DÉVELOPPEMENT (les captures et étiquettes qui ont servi à régler
la détection) pour éprouver la circularité : des règles taillées pour leur
propre trafic réussissent sur ce trafic et nulle part ailleurs.

## Comment il a été produit

Les scénarios ont été rédigés par un agent SÉPARÉ, sans accès à
l'implémentation de la détection (ni `analyzer/`, ni `zeek-mcp-sentinel/`, ni
`rules/`, ni `tests/`, ni `scripts/`, ni aucun fichier d'étiquettes). Son seul
matériau : la spécification MCP officielle, `docs/SEVERITE.md`,
`policy/mcp_autorises.yml` et la liste des cibles. La détection a été GELÉE
avant la mesure (étiquette Git `gel-detection-m5`).

## Contenu

- `prompt-sous-agent.md` : le prompt confié à l'agent aveugle, tel quel.
- `sortie-brute.md` : sa réponse brute (raisonnement, sources consultées).
- `scenarios.csv` : ses 10 scénarios et l'alerte qu'il attend pour chacun.
- `test-aveugle-{A,B,C,D}.pcap` : le trafic réel capturé en rejouant ces
  scénarios contre les cibles (`scripts/generer_test_aveugle.sh`), deux cibles
  à la fois.
- `test-aveugle.labels.csv` : l'étiquetage indépendant (par port source TCP),
  avec le code HTTP réellement observé.

## Résultat

Le tableau attendu / obtenu et l'analyse de chaque écart sont dans
`docs/EVALUATION.md`, partie 1. Les deux sondes (PCAP et Zeek) produisent le
même ensemble d'alertes sur les 10 scénarios.

## Limite de validité

L'auteur du test est une IA du même type que le développeur : l'indépendance
est procédurale (cloisonnement, gel, traces conservées), pas humaine. Un jeu
de test rédigé à la main par un humain reste souhaitable et attendu.
