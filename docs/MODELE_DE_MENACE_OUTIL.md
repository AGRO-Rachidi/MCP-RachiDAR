# Modèle de menace de MCP-RachiDAR lui-même (M10.1)

Un outil de sécurité fragile est pire que pas d'outil : il donne une fausse
assurance et offre un point d'entrée. Ce document recense, composant par composant,
ce qu'un attaquant contrôle, ce qu'il peut viser, la parade en place et le lot de la
mission 10 qui traite le reste. Il complète docs/MODELE_DE_MENACE.md (menaces contre
les serveurs MCP surveillés, et premières attaques contre l'outil en missions 9 et
9-bis).

Statut de chaque ligne : **constaté** (lecture du code ou de la configuration, le
2026-11-13), **à confirmer** (hypothèse à vérifier par une attaque réelle en M10.6),
**mesuré** (déjà vérifié par une mesure, renvoi donné).

## Ce qu'on protège

1. **La justesse de la détection** : une sonde qui plante ou se trompe est une
   évasion offerte à l'attaquant.
2. **Les actions** (SOAR) : arrêter un conteneur, marquer un serveur ; mal protégées,
   elles deviennent une arme contre l'organisation.
3. **La machine hôte** : le tableau de bord parle au démon Docker, ce qui équivaut à
   un accès administrateur.
4. **Les données** : adresses des postes, noms d'outils, constats (docs/DONNEES_PERSONNELLES.md).
5. **La confiance de l'analyste** : journaux, inventaire et graphe falsifiés.

## Qui attaque

- **A1, attaquant sur le réseau surveillé** : il contrôle le trafic que les sondes lisent
  (paquets mal formés, corps énormes, noms piégés) et les identités annoncées.
- **A2, page web piégée** ouverte par un analyste sur sa machine : elle vise le tableau
  de bord local (127.0.0.1:5000) par CSRF ou rebinding DNS.
- **A3, poste ou serveur compromis** dont les données remontent (osquery, journaux de
  proxy) : chaînes contrôlées jusque dans Neo4j et le tableau de bord.
- **A4, attaquant de la chaîne d'approvisionnement** : paquet Python, image Docker,
  bibliothèque JavaScript servie par un CDN.
- **A5, utilisateur local non administrateur** de la machine de l'outil (fichiers de
  politique, d'état et journaux).

## Composants, menaces, parades

| Composant | Ce que l'attaquant contrôle | Menace | Parade en place | Statut | Lot |
|---|---|---|---|---|---|
| Sondes passives (PCAP, Zeek et paquet, proxy, osquery, réponses lues par la sonde active, registre, OSV) | octets du trafic, JSON, en-têtes, noms (A1, A3) | plantage ou blocage (détection éteinte) ; épuisement mémoire ; mauvaise lecture | lecture en flux, tailles et nombres bornés ; jusqu'à trois lectures d'un même flux TCP contradictoire ; ce que la sonde ne peut pas lire est SIGNALÉ (EVASION_SUSPECTE), jamais tu | **mesuré** : fuzzing (docs/FUZZING.md), 20 essais d'évasion du 2026-12-15 (docs/BANC_EVASION.md) | M10.4 (fuzzing) |
| Identité annoncée par un serveur | nom, version, liste d'outils (A1) | fausse alerte de version vulnérable ; vulnérabilité masquée ; constats éclatés | identité déclarative, jamais décisionnelle (9B.1, 9B.5) | **constaté** (objection 26) | M10.6 (recoupement osquery) |
| Neo4j | chaînes venues du trafic (A1, A3) | injection Cypher ; mot de passe par défaut ; exposition réseau | requêtes paramétrées ; ports liés à 127.0.0.1 ; aucun mot de passe de repli ; conteneur non root, en lecture seule ; mot de passe jamais envoyé à un port tenu par un autre compte | **mesuré** (M10.2, M10.3) | M10.2, M10.3 |
| Tableau de bord (Flask) : lecture | requêtes HTTP (A2) | lecture des constats et de l'inventaire par une page piégée (rebinding DNS : le tableau de bord ne contrôle pas l'en-tête Host) | comptes et rôles, Host et Origin contrôlés, sessions tenues côté serveur (30 min d'inactivité, 8 h au plus) ; adresses des postes masquées pour un lecteur | **mesuré** (M10.2, pentest du 2026-12-15) | M10.2, M10.6 |
| Tableau de bord : actions SOAR (`/api/soar/*`) | requêtes POST (A2) | arrêter un conteneur, marquer un serveur « inventorié » ou « surveillé » à la place de l'analyste | rôle vérifié par le serveur, jeton CSRF, mot de passe redemandé et motif obligatoire pour isoler, journal scellé | **mesuré** (M10.2, tests/test_gestion.py) | M10.2 (M11.2 pour l'audit) |
| Tableau de bord : affichage | chaînes stockées dans Neo4j (A1, A3) | script injecté (XSS stockée) | aucun gestionnaire en ligne, CSP stricte, esc() partout ; noms d'outils imités signalés (analyzer/noms_suspects.py) | **mesuré** (M10.2) ; aucun vrai navigateur utilisé pour les essais | M10.2, M10.6 |
| Tableau de bord : en-têtes et erreurs | (A2) | cadrage de la page, absence de CSP ; messages d'exception renvoyés tels quels (`str(e)`) ; entrée `port` non numérique : erreur 500 | CSP, cadrage interdit, messages génériques, entrées validées | **mesuré** (M10.2) | M10.2 |
| Accès Docker | (A2 par les actions) | le tableau de bord appelle le démon Docker de l'hôte (`docker.from_env()`) : équivalent administrateur | intermédiaire séparé qui ne sait qu'arrêter un conteneur d'une liste fermée | **mesuré** (M10.2) | M10.2 (intermédiaire limité) |
| Bibliothèque vis.js | contenu servi par le CDN (A4) | script modifié exécuté dans le tableau de bord ; fuite de l'ouverture du tableau de bord vers un tiers | servie par l'outil lui-même, plus aucun CDN | **mesuré** (M10.2) | M10.2, M10.5 |
| Dépendances Python | paquets (A4) | paquet compromis ou vulnérable | verrous avec empreintes SHA-256 (transitives comprises), SBOM, pip-audit en CI, actions et images figées par empreinte (docs/CHAINE_APPROVISIONNEMENT.md) | **mesuré** (M10.5) : grille 0/10 -> 10/10 ; reste : un paquet compromis à la source garde une empreinte valide ; l'Anaconda de développement n'est pas installé depuis le verrou | M10.5 |
| Images Docker | images (A4) | image modifiée | versions figées, empreintes relevées pour plusieurs images | partiel | M10.3, M10.5 |
| Conteneurs du laboratoire et de l'outil | (A1 après compromission d'un conteneur) | évasion, rebond | pas de socket Docker monté, pas de conteneur privilégié (**constaté**) ; mais aucun utilisateur non root, système de fichiers en écriture, capacités par défaut | **constaté** | M10.3 |
| Politique YAML | fichier (A5) | élargir la sonde active, masquer un serveur, déclarer un attaquant comme sonde | lecture sûre, alias refusés ; anciennes versions gardées ; changements notés à chaque analyse ; réglages qui affaiblissent une détection affichés en bandeau | **mesuré** (tests/test_gestion.py) ; un compte qui peut écrire le fichier garde le dernier mot | M10.3 |
| Journaux, constats, états, événements SIEM | fichiers (A5) | effacer ou altérer des alertes ; clore des constats à tort | écriture atomique des états ; droits 0600 ; journal de sécurité scellé ligne par ligne (HMAC) | **mesuré** ; limites : fichier effacé en entier, ou clé `.env` volée : recopier le journal vers une autre machine | M10.3, M11.2 |
| Secrets (.env, jetons, certificats du labo) | (A5) | lecture des secrets | .env jamais versionné ; contrôle des fuites en CI ; certificats dans mesures/ (non versionné) | **constaté** | M10.3 |
| Sonde active | politique (A5), réponses des cibles (A1) | scanner détourné ; réponse piégée | désactivée par défaut, plages déclarées, débit, journal, anti-SSRF (M9.1) | **mesuré** (M9.1) | M10.4 (réponses fuzzées) |

## Hors périmètre de la mission 10

- Une machine hôte déjà compromise en administrateur : l'outil ne peut pas se défendre.
- La revue par un tiers indépendant : M14.

## Menaces humaines (revue du 2026-12-15)

L'attaquant n'est pas toujours dehors. Ces cas supposent une personne qui a déjà un accès.

| Cas | Parade en place | Ce qui reste |
|---|---|---|
| Un collègue ajoute son serveur caché à la liste autorisée | mot de passe redemandé, responsable différent, changement noté au journal et montré en bandeau à l'analyse suivante | deux administrateurs complices |
| « C'est normal chez nous » par fatigue | motif, durée limitée, seconde personne pour HAUTE et CRITIQUE, pause après 5 décisions en 10 minutes ; l'accord tombe si la situation change | avec un seul compte, pas de seconde personne : 7 jours au plus, et c'est affiché |
| Un nom d'outil imite un outil autorisé | le constat le dit et déconseille l'ajout | table de lettres jumelles courte ; tout mélange d'alphabets est signalé |
| Noyer un vrai point sous des faux | machine qui porte 20 serveurs inconnus ou plus mise en avant ; total toujours affiché | inondation répartie sur beaucoup d'adresses |
| Lancer une écoute du réseau depuis la page | administrateur, mot de passe de l'outil PUIS de l'ordinateur (fenêtre du système), carte choisie dans une liste fermée, trois questions datées, journal | qui possède les deux mots de passe peut écouter |
| Se servir de l'outil pour surveiller des collègues | lecteur sans adresses, export avec motif et mot de passe, journal | un analyste malveillant voit les adresses |
| Poste laissé ouvert | mot de passe redemandé pour isoler, exporter, changer politique et comptes | les autres actions pendant 30 minutes au plus |
| Se déclarer premier administrateur avant la bonne personne | clé tirée au hasard par l'icône, une fois, 15 minutes, machine locale seulement | un autre compte de la machine peut lire l'adresse ouverte (liste des processus) pendant l'instant où le navigateur démarre |
| Mise à jour piégée | changements montrés, accord demandé, bibliothèques vérifiées par empreinte | pas encore de signature des versions |

## Suite

Lignes mises à jour le 2026-12-16. Les essais et leurs scores avant et après correction sont dans
docs/EVALUATION.md et docs/JOURNAL.md.
