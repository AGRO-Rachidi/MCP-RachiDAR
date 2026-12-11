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
| Sondes passives (PCAP, Zeek et paquet, proxy, osquery, réponses lues par la sonde active, registre, OSV) | octets du trafic, JSON, en-têtes, noms (A1, A3) | plantage ou blocage (détection éteinte) ; épuisement mémoire ; mauvaise lecture | lecture en flux et connexions libérées (M4.3) ; lectures bornées de la sonde active (M9.1) ; extraire_sni borné | plantages possibles non mesurés : **à confirmer** | M10.4 (fuzzing) |
| Identité annoncée par un serveur | nom, version, liste d'outils (A1) | fausse alerte de version vulnérable ; vulnérabilité masquée ; constats éclatés | identité déclarative, jamais décisionnelle (9B.1, 9B.5) | **constaté** (objection 26) | M10.6 (recoupement osquery) |
| Neo4j | chaînes venues du trafic (A1, A3) | injection Cypher ; mot de passe par défaut ; exposition réseau | requêtes paramétrées partout (aucune construite par concaténation : **constaté**) ; ports liés à 127.0.0.1 ; envoi de statistiques coupé (M9.7) ; mot de passe lu depuis .env, valeur de repli connue `change-me-in-env-file` si absent | injection : **à confirmer** par tests piégés | M10.2, M10.3 |
| Tableau de bord (Flask) : lecture | requêtes HTTP (A2) | lecture des constats et de l'inventaire par une page piégée (rebinding DNS : le tableau de bord ne contrôle pas l'en-tête Host) | écoute sur 127.0.0.1 par défaut | **constaté** : aucune authentification, aucun contrôle du Host ; exploitation **à confirmer** | M10.2, M10.6 |
| Tableau de bord : actions SOAR (`/api/soar/*`) | requêtes POST (A2) | arrêter un conteneur, marquer un serveur « inventorié » ou « surveillé » à la place de l'analyste | corps JSON exigé (un formulaire HTML classique ne peut pas l'envoyer : à confirmer) ; conteneurs arrêtables limités à une table connue | **constaté** : aucune authentification, aucun jeton CSRF, aucun journal d'audit | M10.2 (M11.2 pour l'audit) |
| Tableau de bord : affichage | chaînes stockées dans Neo4j (A1, A3) | script injecté (XSS stockée) | fonction esc() sur la plupart des champs | **constaté** : adresse et port insérés TELS QUELS dans des attributs onclick des boutons SOAR ; des ports non numériques contenant une apostrophe ont existé (M9.3) ; exploitation **à confirmer** | M10.2, M10.6 |
| Tableau de bord : en-têtes et erreurs | (A2) | cadrage de la page, absence de CSP ; messages d'exception renvoyés tels quels (`str(e)`) ; entrée `port` non numérique : erreur 500 | aucune | **constaté** | M10.2 |
| Accès Docker | (A2 par les actions) | le tableau de bord appelle le démon Docker de l'hôte (`docker.from_env()`) : équivalent administrateur | liste fermée des conteneurs arrêtables | **constaté** | M10.2 (intermédiaire limité) |
| Bibliothèque vis.js | contenu servi par le CDN (A4) | script modifié exécuté dans le tableau de bord ; fuite de l'ouverture du tableau de bord vers un tiers | aucune : version 4.21.0 chargée depuis cdnjs, sans empreinte d'intégrité (SRI) | **constaté** | M10.2, M10.5 |
| Dépendances Python | paquets (A4) | paquet compromis ou vulnérable | verrous avec empreintes SHA-256 (transitives comprises), SBOM, pip-audit en CI, actions et images figées par empreinte (docs/CHAINE_APPROVISIONNEMENT.md) | **mesuré** (M10.5) : grille 0/10 -> 10/10 ; reste : un paquet compromis à la source garde une empreinte valide ; l'Anaconda de développement n'est pas installé depuis le verrou | M10.5 |
| Images Docker | images (A4) | image modifiée | versions figées, empreintes relevées pour plusieurs images | partiel | M10.3, M10.5 |
| Conteneurs du laboratoire et de l'outil | (A1 après compromission d'un conteneur) | évasion, rebond | pas de socket Docker monté, pas de conteneur privilégié (**constaté**) ; mais aucun utilisateur non root, système de fichiers en écriture, capacités par défaut | **constaté** | M10.3 |
| Politique YAML | fichier (A5) | élargir la sonde active, masquer un serveur, déclarer un attaquant comme sonde | lecture sûre (`yaml.safe_load` partout : **constaté**) ; journal de la sonde corrélé (M9) | intégrité du fichier non protégée | M10.3 |
| Journaux, constats, états, événements SIEM | fichiers (A5) | effacer ou altérer des alertes ; clore des constats à tort | écriture atomique des états ; journal SIEM en ajout seul (9B.3) | intégrité non protégée (chaîne de hachage prévue en M11.2) | M10.3, M11.2 |
| Secrets (.env, jetons, certificats du labo) | (A5) | lecture des secrets | .env jamais versionné ; contrôle des fuites en CI ; certificats dans mesures/ (non versionné) | **constaté** | M10.3 |
| Sonde active | politique (A5), réponses des cibles (A1) | scanner détourné ; réponse piégée | désactivée par défaut, plages déclarées, débit, journal, anti-SSRF (M9.1) | **mesuré** (M9.1) | M10.4 (réponses fuzzées) |

## Hors périmètre de la mission 10

- Une machine hôte déjà compromise en administrateur : l'outil ne peut pas se défendre.
- L'intégrité cryptographique des journaux (chaîne de hachage) : M11.2.
- La revue par un tiers indépendant : M14.

## Suite

Chaque menace « à confirmer » devient un essai de l'auto-pentest (M10.6), avec son
résultat avant correction (score A) et après (score B).
