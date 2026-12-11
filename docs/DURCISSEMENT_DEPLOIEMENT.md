# Durcir le déploiement de MCP-RachiDAR (M10.3)

Pour l'administrateur qui installe l'outil. Complète docs/SECURITE_TABLEAU_DE_BORD.md
(l'application, M10.2) ; modèle de menace : docs/MODELE_DE_MENACE_OUTIL.md.
Mesure : `python scripts/audit_deploiement.py --execution` (preuves :
docs/deploiement_m10/).

## Idée

Si un attaquant prend la main sur un composant (faille de Neo4j, de Zeek, paquet
réseau piégé qui fait planter un analyseur), il ne doit hériter que du strict
nécessaire : pas root quand c'est possible, aucune capacité du noyau en trop, aucun
disque où déposer un outil, des plafonds de mémoire et de processus, et aucun mot de
passe connu de tous.

## Périmètre

| Composant | Déploiement | Traité ici |
|---|---|---|
| Neo4j | conteneur (docker-compose.yml) | oui |
| Zeek en direct | conteneur (scripts/demo_continue.sh) | oui |
| Secrets (.env, secrets/comptes.json) | fichiers de l'hôte | oui |
| Tableau de bord, intermédiaire Docker | processus Python de l'hôte | non : M10.2 |
| Cibles du laboratoire | conteneurs | NON : vulnérables exprès, jamais déployées chez un utilisateur |
| Bancs de mesure (captures, clients jetables) | conteneurs `--rm` | non : outils de recherche, jamais déployés |

## Réglages

**Neo4j** (`docker-compose.yml`) : utilisateur `7474:7474` (neo4j de l'image, déjà
propriétaire du volume) ; `read_only: true` ; quatre dossiers en mémoire, plafonnés
(`/tmp` 64 Mo et exécutable, car la bibliothèque JNA de Neo4j y dépose du code natif ;
`/logs` 64 Mo ; `conf/` et `run/` 1 Mo, réécrits par le script d'entrée à chaque
démarrage) ; `cap_drop: ALL` ; `no-new-privileges` ; 1 Go de mémoire, 1 processeur,
512 processus (au repos : 40 ; pool Bolt au plus 400, valeur lue dans le serveur par
`SHOW SETTINGS` le 2026-11-14) ; port Bolt seul, sur 127.0.0.1 ; interface web (7474)
**coupée** ; mot de passe obligatoire (`${NEO4J_PASSWORD:?...}`).

**Zeek en direct** : toutes les capacités retirées sauf `NET_RAW` et `NET_ADMIN`
(capture) ; `no-new-privileges` ; disque en lecture seule (seuls `/out` et un `/tmp`
de 64 Mo sont inscriptibles) ; code du dépôt monté en lecture seule ; 1 Go, 128
processus.

**Secrets** : `.env` en droits 600 ; aucun mot de passe de repli dans le code
(scripts, analyzer/, dashboard/) : sans `NEO4J_PASSWORD`, chaque composant s'arrête
avec un message au lieu d'essayer la valeur d'exemple ; `.env.example` ne contient plus
de valeur, seulement la commande pour en tirer une au hasard.

## Mise en service

```
cp .env.example .env && chmod 600 .env
# remplir NEO4J_PASSWORD et FLASK_SECRET_KEY :
python3 -c "import secrets;print(secrets.token_urlsafe(24))"
docker compose up -d neo4j
python3 scripts/audit_deploiement.py --execution     # attendu : 24/25
```

**Attention, base déjà créée** : Neo4j ne lit `NEO4J_AUTH` qu'à la PREMIÈRE création
du volume. Pour changer le mot de passe d'une base existante, le changer d'abord DANS
la base (`ALTER CURRENT USER SET PASSWORD FROM '...' TO '...'` sur la base `system`),
puis dans `.env`. Changer `.env` seul coupe l'outil de sa base.

## Limites assumées

- **Zeek reste root** (critère rouge publié). Essai M10.3 : sous un compte ordinaire,
  la capture est refusée (`pcap_error: socket: Operation not permitted`), car Docker
  n'accorde pas les capacités ajoutées à un utilisateur non root. Alternative non
  retenue : image dérivée avec capacités gravées sur le binaire (`setcap`), qui
  permettrait le non-root mais est incompatible avec `no-new-privileges` et ajoute une
  image à maintenir. Soumis au superviseur.
- Journaux de Neo4j en mémoire : perdus à chaque redémarrage (le diagnostic d'un
  plantage passé n'est plus possible après coup).
- Interface web de Neo4j coupée : pour l'explorer ponctuellement, mettre
  `NEO4J_server_http_enabled: "true"`, rouvrir `127.0.0.1:7474:7474` ; elle a alors
  besoin d'environ 106 Mo dans `/tmp` (archive mesurée), à prévoir dans le plafond.
- Le tableau de bord et l'intermédiaire Docker tournent sur l'hôte, sans conteneur :
  leur isolation repose sur le compte qui les lance (M10.2).
- Audit statique par motifs : il lit les fichiers, il ne prouve pas l'absence de
  toute autre configuration dangereuse.
