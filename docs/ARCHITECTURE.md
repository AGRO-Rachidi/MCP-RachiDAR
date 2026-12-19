# Architecture de MCP-RachiDAR

Ce document décrit comment l'outil est construit, du plus général au plus précis, sur le
modèle des documents d'architecture des grands projets (vues « C4 » : contexte, conteneurs,
composants, puis code). Chaque niveau répond à une question différente :

| Niveau | Question | Pour qui |
|---|---|---|
| 1. Contexte | Où se place l'outil dans l'entreprise ? | décideur, RSSI |
| 2. Conteneurs | De quels programmes est-il fait, et où tournent-ils ? | administrateur |
| 3. Composants | Quels modules, et qui appelle qui ? | développeur, relecteur |
| 4. Parcours | Que devient un paquet, de la carte réseau à l'écran ? | tous |
| 5. Données | Quels fichiers, qui les écrit, qui les lit ? | administrateur, juriste |
| 6. Confiance | Où un attaquant peut-il agir, et qu'est-ce qui l'arrête ? | sécurité |
| 7. Déploiement | Quelles façons de l'installer ? | administrateur |
| 8. Décisions | Pourquoi ces choix plutôt que d'autres ? | relecteur |

Pour une explication pas à pas destinée à un débutant : `docs/ANATOMIE.md`. Pour l'utilisation :
`docs/GUIDE_UTILISATEUR.md`. Les schémas ci-dessous s'affichent en images sur GitHub (format
Mermaid) ; dans un simple éditeur de texte, ils restent lisibles comme une liste de flèches.

## 1. Contexte : l'outil dans l'entreprise

MCP-RachiDAR **écoute** le réseau ; par défaut il n'envoie rien. Il voit les échanges entre les
clients MCP (agents d'IA, éditeurs de code) et les serveurs MCP, quand ils passent devant lui en
clair ou derrière un proxy qui déchiffre.

```mermaid
flowchart LR
    analyste([Analyste du SOC])
    agents[Clients MCP<br/>agents d'IA, éditeurs]
    serveurs[Serveurs MCP<br/>déclarés ou non]
    proxy[Proxy inverse<br/>nginx ou Envoy, facultatif]
    rachidar[[MCP-RachiDAR]]
    siem[(SIEM<br/>Wazuh ou autre)]
    postes[Postes gérés<br/>osquery, facultatif]

    agents -- requêtes MCP en HTTP --> serveurs
    agents -. HTTPS .-> proxy -. HTTP .-> serveurs
    serveurs -. copie du trafic, port miroir .-> rachidar
    proxy -. journaux .-> rachidar
    postes -. inventaire .-> rachidar
    rachidar -- constats --> analyste
    rachidar -- événements --> siem
```

Ce que l'outil ne voit pas, par construction : le contenu d'un TLS de bout en bout, les serveurs
qui ne parlent qu'à l'intérieur d'une machine (stdio), et un serveur que personne n'appelle
(détail : section 9 de l'article et `docs/MODELE_DE_MENACE.md`).

## 2. Conteneurs : les programmes qui le composent

« Conteneur » au sens C4 : un programme qui tourne à part (pas forcément un conteneur Docker).

```mermaid
flowchart TB
    subgraph capteurs[Capteurs, en lecture seule]
        pcap[Sonde PCAP<br/>Python, analyzer/mcp_fingerprint.py]
        zeek[Paquet Zeek<br/>zeek-mcp-rachidar/]
        proxylu[Lecteur de journaux de proxy<br/>analyzer/proxy_parser.py]
        live[Capture en direct<br/>tcpdump + analyzer/rachidar_live.py]
    end
    subgraph coeur[Cœur]
        regles[Règles communes<br/>analyzer/mcp_common.py]
        politique[Politique<br/>analyzer/politique.py]
        constats[Constats<br/>analyzer/constats.py]
    end
    subgraph sorties[Sorties]
        tableau[Tableau de bord web<br/>dashboard/, 127.0.0.1:5000]
        siemout[Événements SIEM<br/>analyzer/transitions_constats.py]
        neo[(Neo4j, facultatif<br/>graphe des relations)]
    end
    commande[Commande unique<br/>./mcp-rachidar]

    live --> pcap
    pcap --> regles
    zeek --> regles
    proxylu --> regles
    regles --> politique --> constats
    constats --> tableau
    constats --> siemout
    constats -.-> neo
    commande --> pcap & tableau & siemout & live
```

| Programme | Langage | Rôle | Quand l'utiliser |
|---|---|---|---|
| Sonde PCAP | Python | lit une capture, reconstruit TCP et HTTP, extrait le JSON-RPC | enquête, capture déposée dans la page, capture en direct |
| Paquet Zeek | Zeek | ajoute les champs MCP au journal `http.log` | surveillance continue d'un réseau chargé (environ 175 Mb/s mesurés) |
| Lecteur de proxy | Python | lit les journaux nginx ou Envoy | quand TLS se termine sur un proxy |
| Capture en direct | tcpdump + Python | coupe le trafic en fichiers de 30 s et les analyse avec le précédent | bouton « Surveiller en direct » |
| Tableau de bord | Python (Flask) | écran de l'analyste, comptes, politique par formulaire | usage quotidien |
| Neo4j | Java (conteneur) | graphe « qui parle à qui » | facultatif ; l'outil marche sans |

## 3. Composants : les modules et leurs liens

Une règle d'or : **la logique de détection n'existe qu'à un seul endroit**,
`analyzer/mcp_common.py`. Les sondes ne font que lui apporter une requête reconstruite. Ce que
les tests vérifient est donc exactement ce qui tourne, quelle que soit la sonde.

| Module | Rôle | Lit | Écrit |
|---|---|---|---|
| `mcp_common.py` | reconnaître MCP, décoder le corps, comparer en-têtes et corps, résultat et gravité | une requête et sa réponse | un événement brut |
| `mcp_fingerprint.py` | sonde PCAP : réassemblage TCP, découpage HTTP | fichier `.pcap` | événements bruts (JSON Lines) |
| `zeek_parser.py` | sonde Zeek | `http.log`, `conn.log` | événements bruts |
| `proxy_parser.py` | troisième sonde | journaux de proxy | événements bruts |
| `politique.py` | qui est autorisé (serveurs, outils, versions, sorties) | `policy/*.yml` | réponse oui ou non |
| `verifier_politique.py` | trouver les fautes de frappe de la politique | `policy/*.yml` | liste d'erreurs lisibles |
| `constats.py` | des événements bruts aux constats (faiblesse de serveur, tentative de client, inventaire) | événements | `logs/…constats.jsonl` |
| `que_faire.py` | une consigne claire par constat | constat | texte |
| `decisions.py` | « c'est normal chez nous », « c'est réglé » | page web | `policy/decisions.json` |
| `transitions_constats.py` | n'émettre au SIEM que les changements (apparition, hausse, fermeture) | constats + état | `logs/…constats-evenements.log` |
| `agregation.py` | regrouper les répétitions dans une fenêtre | événements | groupes |
| `fusion.py` | une seule fiche par serveur, toutes sources confondues | toutes les vues | inventaire fusionné |
| `sonde_active.py` | facultatif : une question en lecture seule à un candidat | adresse déclarée | résultat de sonde + journal |
| `osquery_parser.py` | facultatif : inventaire des postes | journaux osquery | événements de poste |
| `registre_mcp.py` | serveurs publics connus (noms TLS et DNS) | registre officiel figé | événements |
| `versions_vulnerables.py` | version annoncée contre la base OSV figée | identité annoncée | constat de version |
| `tls_metadata.py` | ce qui reste visible sous TLS (SNI) | capture | événements TLS |
| `noms_suspects.py` | noms d'outils qui en imitent d'autres (homoglyphes) | noms d'outils | alerte |
| `rachidar_live.py`, `surveillance.py` | capture en direct, état partagé avec la page | tcpdump | fichiers d'état |
| `dashboard/app.py` | pages et API du tableau de bord | constats, politique | réponses HTTP |
| `dashboard/securite.py` | comptes, mots de passe (scrypt), CSRF, ralentissement des essais, code de secours | `secrets/comptes.json` | idem |
| `dashboard/serveur.py` | serveur web avec délais et 64 connexions au plus | | |
| `dashboard/journal_securite.py` | qui s'est connecté, qui a changé quoi | | `logs/` (scellé) |
| `dashboard/intermediaire_docker.py` | seul passage, limité, vers Docker | socket local | |

## 4. Parcours d'un paquet, de la carte réseau à l'écran

```mermaid
sequenceDiagram
    participant R as Réseau (port miroir)
    participant S as Sonde (PCAP ou Zeek)
    participant C as Règles communes
    participant P as Politique
    participant K as Constats
    participant T as Tableau de bord
    participant W as SIEM
    R->>S: paquets TCP
    S->>S: réassemble TCP, découpe HTTP,<br/>apparie requête et réponse
    S->>C: requête + réponse reconstruites
    C->>C: est-ce du MCP ? méthode, outil, version,<br/>en-têtes contre corps, code de réponse
    C->>P: ce serveur, cet outil, cette version sont-ils autorisés ?
    P-->>C: oui / non
    C->>K: événement brut (preuve)
    K->>K: classe : faiblesse de serveur,<br/>tentative de client, ou simple inventaire
    K->>T: un constat par serveur et par problème
    K->>W: une ligne seulement si le constat apparaît,<br/>s'aggrave ou se ferme
```

Si la sonde rencontre quelque chose qu'elle ne sait pas lire (deux versions des mêmes octets,
jeu de caractères inattendu, fragments perdus), elle **le dit** par un événement dédié au lieu de
se taire : `TENTATIVE_EVASION`, `ACCES_RESULTAT_NON_VU`, `SURVEILLANCE_INTERROMPUE`.

## 5. Données : quels fichiers, qui les écrit, qui les lit

| Fichier ou dossier | Contenu | Écrit par | Versionné ? |
|---|---|---|---|
| `policy/mcp_autorises.yml` | politique d'exemple du labo | humain | oui |
| `policy/ma_politique.yml` | VOTRE politique | humain, par la page | non |
| `policy/decisions.json` | décisions « normal chez nous » / « réglé » | page | non |
| `secrets/comptes.json` | comptes du tableau de bord (empreintes scrypt) | page | jamais |
| `.env` | réglages locaux (mot de passe Neo4j, clé de session) | installateur | jamais |
| `logs/mcp-rachidar.log` | événements bruts | sondes | non |
| `logs/…constats.jsonl`, `…constats-etat.json` | constats et leur état | constats | non |
| `logs/…constats-evenements.log` | lignes pour le SIEM | transitions | non |
| `datasets/mcp-rachidar-corpus-v1/` | corpus étiqueté du labo (CC BY 4.0) | nous | oui |

Minimisation : l'outil ne garde jamais les arguments d'un appel d'outil, les réponses ni la
valeur d'un identifiant ; seulement le nom de l'outil et la présence d'un identifiant
(`PRIVACY.md`).

## 6. Frontières de confiance

```mermaid
flowchart LR
    subgraph hostile[Non fiable : tout ce qui vient du réseau]
        trafic[Paquets, en-têtes, corps JSON,<br/>noms annoncés par les serveurs]
        registre[Registre MCP public]
    end
    subgraph machine[Machine de l'outil]
        sondes[Sondes : bornes de mémoire,<br/>lecture tolérante, fuzzing]
        coeur2[Règles, politique, constats]
        page[Tableau de bord<br/>127.0.0.1, comptes, CSRF]
    end
    subgraph humains[Humains]
        analyste2[Analyste]
        admin[Administrateur de la machine]
    end
    trafic --> sondes --> coeur2 --> page --> analyste2
    registre --> coeur2
    admin -. mot de passe système (pkexec) .-> page
```

| Frontière | Menace | Protection | Reste ouvert |
|---|---|---|---|
| Réseau vers sondes | paquet piégé qui plante ou aveugle la sonde | lecture bornée (16 Mo par sens, 50 000 connexions), fuzzing de 26 cibles, la sonde signale ce qu'elle ne lit pas | réponse forgée complète crue ; Zeek ne lit que 4 096 octets du corps |
| Serveur vers constats | serveur qui ment sur son nom ou sa version | règles fondées sur le comportement, version « à confirmer » | identité non vérifiable par le protocole |
| Registre public | nom populaire publié pour noyer l'analyste | registre traité comme non fiable, nom générique seul jamais alerté | |
| Navigateur vers tableau de bord | XSS, CSRF, devinette de mot de passe | 127.0.0.1 par défaut, CSRF, en-têtes, ralentissement, sessions côté serveur | |
| Humain vers outil | décision abusive, compte oublié | décisions graves relues par une seconde personne, code de secours, mot de passe de la machine pour « mot de passe oublié » | l'administrateur de la machine peut tout |
| Outil vers Docker | accès total au démon Docker | intermédiaire limité (`intermediaire_docker.py`) | |
| Capture | droits root | `pkexec` ne donne des droits qu'à tcpdump, rendus aussitôt (`-Z`) | Zeek en direct capture en root dans son conteneur |

Détail : `docs/MODELE_DE_MENACE_OUTIL.md` et section 9 de l'article.

## 7. Déploiements possibles

| Façon | Ce qu'il faut | Pour qui |
|---|---|---|
| Une capture déposée dans la page | Linux, Python, rien d'autre | essai, enquête |
| Bouton « Surveiller en direct » | tcpdump, mot de passe de la machine | petit réseau, poste d'analyste |
| Zeek + paquet `zeek-mcp-rachidar` sur un port miroir | une machine dédiée | surveillance continue |
| Journaux du proxy inverse | accès aux journaux nginx ou Envoy | trafic chiffré terminé sur le proxy |
| Laboratoire complet (`docker compose --profile labo`) | Docker, environ 2 Go de mémoire pour deux cibles | recherche, reproduction des CVE |

Pas encore fait (journal) : service d'entreprise avec HTTPS et authentification unique (SSO),
plusieurs capteurs centralisés, Windows.

## 8. Décisions d'architecture et leurs raisons

Format court inspiré des « Architecture Decision Records » : décision, raison, alternative
écartée, conséquence.

1. **Une seule source de règles pour toutes les sondes.** Raison : deux implémentations
   divergeraient. Écarté : règles réécrites en Zeek seul. Conséquence : les deux sondes donnent le
   même ensemble d'alertes sur les mêmes captures (vérifié, `docs/EVALUATION.md`).
2. **Constats plutôt qu'une alerte par requête.** Raison : MCP produit des requêtes « suspectes » par
   conception (OAuth commence sans jeton). Écarté : seuils de fréquence seuls. Conséquence mesurée :
   3 vrais problèmes sur 36 perdus, tous d'un même produit (article, section 7).
3. **Reconnaître un serveur déclaré par son adresse IP, jamais par l'en-tête Host.** Raison : le
   client écrit cet en-tête. Écarté : nom DNS seul. Conséquence : une entrée sans IP reste plus
   faible, et c'est signalé (`AUTORISATION_PARTAGEE`).
4. **Écouter d'abord, sonder seulement sur demande.** Raison : ne rien envoyer par défaut, ne pas
   déranger le réseau surveillé. Écarté : balayage actif permanent. Conséquence : un serveur que
   personne n'appelle reste invisible, sauf sonde active ou inventaire de poste.
5. **Neo4j facultatif.** Raison : 27 s rien que pour charger sa bibliothèque sur une machine
   modeste. Conséquence : l'outil démarre sans base, le graphe est un plus.
6. **Pas de dépendance nouvelle sans justification écrite.** Exemple : waitress écarté pour le
   serveur web (une dépendance de plus, sans TLS) ; délais et plafond écrits dans
   `dashboard/serveur.py`.
7. **Tout ce qui sort de l'outil est figé par empreinte** (dépendances Python, images Docker,
   actions de CI). Raison : qu'un relecteur reconstruise exactement ce que nous avons mesuré
   (`docs/CHAINE_APPROVISIONNEMENT.md`, `docs/REPRODUCTIBILITE.md`).

---

## Annexe : les deux sondes et leurs performances en détail

### Le principe : une seule définition des règles, deux chemins d'entrée

```
      Trafic réseau (HTTP + JSON-RPC MCP)
         |                         |
   capture PCAP               journaux Zeek (http.log enrichi
   (enquête, hors-ligne)       par le paquet zeek-mcp-rachidar)
         |                         |
   analyzer/mcp_fingerprint   analyzer/zeek_parser
         \                         /
          \   MÊMES règles        /   <- analyzer/mcp_common.py (source unique)
           \  + politique        /         analyzer/politique.py
            v                   v
                 alertes JSON Lines (même schéma)
```

La logique de détection (empreinte MCP, désynchronisation en-tête/corps,
version, résultat et sévérité, gouvernance) vit à UN seul endroit,
`analyzer/mcp_common.py`. Les deux sondes ne font que lui FOURNIR une requête
reconstruite, chacune depuis sa source. Conséquence vérifiée (M5.1) : sur les
mêmes captures, les deux sondes produisent le même ensemble d'alertes. Ce que
l'on teste est donc exactement ce qui tourne, quel que soit le chemin d'entrée.

### Deux sondes, deux usages

### Sonde PCAP (`analyzer/mcp_fingerprint.py`) : la RECHERCHE et l'enquête

- Lit un fichier de capture, en flux (sans tout charger en mémoire), avec
  réassemblage TCP. Elle voit le CONTENU complet : en-têtes, corps JSON-RPC,
  noms d'outils, versions.
- Usage : analyse hors-ligne, enquête a posteriori sur une capture, étude, et
  c'est l'implémentation de référence qui définit le comportement attendu.
- Prix : plus lente (Python, analyse riche), et elle garde un état par flux et
  par serveur pour toute l'analyse (voir docs/PERFORMANCES.md).

### Sonde Zeek (`analyzer/zeek_parser.py` + paquet `zeek-mcp-rachidar/`) : le DÉPLOIEMENT

- Zeek (C++) observe le réseau en continu et écrit des journaux ; notre paquet
  ajoute à `http.log` le strict nécessaire à la détection MCP (présence d'un
  en-tête d'authentification, en-têtes Mcp-*, méthode et nom d'outil lus dans
  les premiers 4 Ko du corps, versions). `zeek_parser.py` lit ces journaux et
  applique les mêmes règles.
- Usage : surveillance CONTINUE dans un SOC, là où Zeek est souvent déjà
  déployé ; sortie Sigma -> Lucene pour Wazuh.
- Prix d'une conception prudente : minimisation des données. Le paquet ne
  journalise JAMAIS la valeur d'un en-tête d'authentification (seulement sa
  présence), ni les arguments d'outils, ni le corps au-delà de la borne. Donc
  certaines comparaisons fines du PCAP ne sont pas disponibles côté Zeek
  (par exemple Mcp-Name contre corps ; voir la table de couverture dans
  docs/DESYNC.md et docs/ZEEK.md).

### Pourquoi les deux, et pas une seule

- Un SOC ne peut pas rejouer tout son trafic dans un analyseur Python en
  continu : trop lent et trop gourmand. Zeek, lui, tient le débit réseau.
- Mais Zeek seul, par minimisation, ne voit pas tout : pour une enquête
  approfondie sur une capture ciblée, la sonde PCAP apporte le contenu complet.
- Les deux partagent la même source de règles : on développe et on valide une
  fois (sur PCAP, riche), on déploie en continu (sur Zeek), sans divergence de
  comportement. C'est l'argument central de déploiement.

### Débit et ressources

Les mesures complètes (paquets/s, Mb/s, mémoire) sont dans `docs/PERFORMANCES.md`.
Le débit RÉEL (M6.1) a été mesuré sur le jeu CTU complet (862 Mo de vrai trafic),
démarrage Docker exclu et init Zeek soustrait, trois répétitions médiane :

- **Zeek, environ 180 Mb/s** (un run indépendant a donné 231 Mb/s ; machine
  partagée, variabilité d'environ 30 %), avec OU sans notre paquet : le surcoût
  de notre paquet est NON MESURABLE à la précision de notre banc (plus petit que
  cette variabilité). Le « +70 Mo de mémoire » publié ici en M6.1 était un
  artefact de mesure (cache de la capture facturé au conteneur) : mesurée sur
  le processus Zeek (M9.0), la mémoire vaut environ 160 Mo avec ou sans paquet,
  surcoût d'environ +1 Mo. Notre enrichissement n'a donc pas de coût de débit
  ni de mémoire décelable. C'est la voie du déploiement en
  surveillance continue : à ce débit, un seul capteur suit confortablement un
  lien d'entreprise typique.
- **Après le correctif Zeek de la mission 7-bis (M8.1)** : remesuré avec le
  même protocole, environ 210 à 220 Mb/s avec et sans paquet ; le surcoût du
  paquet corrigé reste non mesurable (docs/PERFORMANCES.md).
- **Correction du 2026-12-11** : pendant ces mesures, Zeek n'arrivait pas à écrire ses
  journaux (docs/PERFORMANCES.md). Chiffre à retenir : **environ 175 Mb/s** avec le paquet,
  démarrage compris ; surcoût indiscernable du bruit.
- **Sonde PCAP (Python), environ 12 Mb/s** : conçue pour l'enquête hors-ligne et
  comme implémentation de référence, pas pour la dorsale d'un grand réseau. Sa
  mémoire (environ 120 Mo ici) croît avec le nombre de flux distincts, pas avec
  le volume brut.
- Les 24 Mb/s cités en M5.6 venaient de petites captures amplifiées où le coût
  FIXE (démarrage, init) dominait ; ils ne reflétaient pas le débit de traitement
  réel. L'argument de déploiement (Zeek pour le continu) est donc bien soutenu :
  Zeek est largement au-dessus de 100 Mb/s, et notre paquet n'y change rien.
- Ces débits restent des bornes basses d'un matériel ancien (i5 de 2014) : sur du
  vrai trafic, une partie des paquets n'est pas du HTTP vers un endpoint MCP et
  est écartée tôt.

### Chaîne de restitution

Les alertes (schéma commun) alimentent :
- les règles Sigma (`rules/sigma/`), converties en Lucene pour Wazuh
  (`rules/wazuh/`) : l'alerte arrive dans le SIEM du SOC ;
- le graphe Neo4j (`analyzer/neo4j_peupler.py`) : inventaire des serveurs,
  agents, outils et de leur durée de vie ;
- le tableau de bord Flask (`dashboard/app.py`), avec échappement HTML de toute
  donnée venue du trafic.

### Ce qui reste hors de portée (par conception)

- Trafic chiffré (TLS) sans point de déchiffrement : ni en-têtes ni corps
  visibles ; seules les métadonnées TLS le sont.
- Attribution derrière un NAT : l'origine réelle d'une sortie peut être perdue.
- Zeek ne lit pas tout le corps (minimisation) : les analyses qui exigent le
  corps complet restent du ressort de la sonde PCAP.
