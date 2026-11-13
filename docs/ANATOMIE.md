# Anatomie de MCP-SENTINEL, expliquée pas à pas

Ce document explique le projet de bout en bout, pour quelqu'un qui débute. Il
sert de support aux séances d'explication. Chaque couche a une analogie, puis
le rôle de chaque composant, le pourquoi du choix, et la question qu'un
relecteur poserait avec sa réponse.

## Le problème, en une phrase

Les agents IA se branchent aux outils internes d'une entreprise via des
serveurs MCP. Mal configurés, ces serveurs deviennent des portes d'entrée. Le
développeur voit son code ; l'analyste SOC, lui, ne voit que le réseau.
MCP-SENTINEL donne à l'analyste un moyen de repérer ces serveurs depuis le
réseau, sans agent sur les machines.

## Le flux de données, en schéma

```
   [ Agents IA ]        [ Serveurs MCP du réseau ]
        |  requêtes MCP (HTTP + JSON-RPC)  |
        v                                  v
   ============== TRAFIC RÉSEAU ==================
        |                         |
        | (capture PCAP)          | (journaux Zeek : http.log + paquet)
        v                         v
   analyzer/mcp_fingerprint   analyzer/zeek_parser
        \                         /
         \   mêmes règles        /   <- analyzer/mcp_common.py (source unique)
          \  (+ politique)      /        + analyzer/politique.py
           v                   v
            [ alertes JSON Lines ]
             /                 \
            v                   v
   rules/sigma -> Wazuh     analyzer/neo4j_peupler -> graphe Neo4j
                                      |
                                      v
                             dashboard/app.py (vue SOC)
```

Idée clé : **deux chemins d'entrée (PCAP, Zeek) mais une seule définition des
règles** (`mcp_common.py`), pour que ce qui est testé soit exactement ce qui
tourne.

## Couche 1 : Découverte

- **Analogie** : un vigile qui regarde qui entre et sort d'un bâtiment, sans
  ouvrir le courrier.
- **Rôle** : repérer, sur le réseau, les flux HTTP qui ressemblent à du MCP.
- **Pourquoi passif** : un SOC n'a pas le droit de perturber la production ;
  observer ne casse rien.
- **Question d'un relecteur** : « et si tout est chiffré (HTTPS) ? » Réponse :
  on ne voit alors que les métadonnées TLS (SNI, empreinte JA3) ; le contenu
  exige un point de déchiffrement. C'est écrit comme limite.

## Couche 2 : Empreinte protocolaire

- **Analogie** : reconnaître une langue à quelques mots typiques.
- **Rôle** : lire les messages et reconnaître le MCP : méthodes JSON-RPC
  (`initialize`, `tools/list`, `tools/call`...) et, depuis 2026-07-28, les
  en-têtes `Mcp-Method`, `Mcp-Name`, `MCP-Protocol-Version`.
- **Composants** : `mcp_fingerprint.py` (lit un PCAP, en flux, avec
  réassemblage TCP) ; `zeek_parser.py` (lit les journaux Zeek) ; le paquet
  `zeek-mcp-sentinel/` qui ajoute à `http.log` les champs MCP nécessaires.
- **Pourquoi deux sondes** : l'analyste travaille parfois sur une capture
  (enquête), parfois sur du Zeek déjà déployé (surveillance continue).
- **Pourquoi le réassemblage** : sur du vrai trafic, un message HTTP arrive en
  plusieurs morceaux ; sans recoller, on perd le contenu (vu réellement sur
  mcp-pinot, qui renvoyait sa liste d'outils en plusieurs segments).
- **Question d'un relecteur** : « pourquoi ne pas juste filtrer l'URL /mcp ? »
  Réponse : un serveur peut être exposé sur n'importe quelle URL ; c'est la
  méthode JSON-RPC dans le corps qui le trahit.

## Couche 3 : Détection

- **Analogie** : une liste de comportements suspects qu'un agent de sécurité
  connaît par cœur.
- **Rôle** : à partir d'une requête lue, lever (ou non) une alerte. Classes :
  absence d'authentification, rebinding DNS, inventaire d'outils exposé,
  désynchronisation en-tête/corps, fréquence anormale, et les alertes de
  gouvernance (serveur non déclaré, outil non autorisé, version obsolète,
  connectivité sortante, identités d'hôte multiples).
- **Choix clé (mission 4-5)** : chaque alerte porte un **résultat** (la
  requête a-t-elle été acceptée, refusée pour authentification, en erreur, ou
  sans réponse vue ?) qui règle sa **sévérité**. Une attaque réussie n'a pas
  la même urgence qu'une tentative bloquée.
- **Format** : règles Sigma (standard ouvert), converties en requêtes Lucene
  pour Wazuh. On n'invente pas un format maison.
- **Question d'un relecteur** : « vos règles ne sont-elles pas taillées pour
  votre propre trafic ? » Réponse : oui, c'est le risque de circularité ;
  d'où le jeu de test tenu à l'écart et gelé (mission 5), et les négatifs
  tiers.

## Couche 4 : Inventaire (gouvernance)

- **Analogie** : un registre municipal des bâtiments : lesquels existent, qui
  en est responsable, depuis quand, avec qui ils communiquent.
- **Rôle** : stocker dans un graphe Neo4j les serveurs, agents, outils et
  leurs relations, plus la durée de vie (première/dernière observation).
- **Politique déclarative** (`policy/mcp_autorises.yml`) : la liste de ce qui
  est autorisé ; tout écart (serveur fantôme, outil interdit, sortie non
  prévue) devient une alerte.
- **Pourquoi un graphe** : les questions de gouvernance sont des questions de
  relations (« quel agent appelle quel outil sur quel serveur ? »).
- **Question d'un relecteur** : « pourquoi la durée de vie ? » Réponse : des
  travaux montrent que beaucoup de serveurs MCP exposés disparaissent en
  quelques jours ; un inventaire ponctuel les manque, une surveillance
  continue les voit.

## Couche 5 : Restitution

- **Analogie** : le tableau de bord d'une salle de contrôle.
- **Rôle** : `dashboard/app.py` montre l'inventaire, les alertes (avec leur
  résultat et sévérité) et la santé du système.
- **Choix de sécurité** : toute donnée venue du trafic (nom d'outil, Host) est
  échappée avant affichage ; une donnée réseau peut venir d'un attaquant.
- **Question d'un relecteur** : « le dashboard peut-il être trompé par un nom
  d'outil piégé ? » Réponse : non, c'est précisément pour cela qu'on échappe
  tout (faille XSS corrigée en mission 3).

## Comment on se vérifie (l'honnêteté du projet)

- **Validation fonctionnelle** : sur le corpus de développement, chaque flux
  est étiqueté indépendamment de la sonde (par le port source TCP), et on
  compare attendu/obtenu.
- **Généralisation** : jeu de test rédigé à l'aveugle, détection gelée avant
  la mesure (mission 5). On publie DEUX scores (accord brut avec l'analyste et
  score arbitré selon les règles écrites d'avance) sans rien masquer
  (`docs/EVALUATION.md` partie 1).
- **Négatifs** : trafic tiers réel sans MCP, pour compter les faux positifs, y
  compris des « négatifs difficiles » en JSON-RPC 2.0 non-MCP comme geth
  (`docs/EVALUATION.md` parties 2 et 3).
- **Reproductibilité** : images Docker figées, empreintes SHA-256, scripts
  versionnés.
- **Limites écrites noir sur blanc** : TLS chiffré, NAT, trafic de
  laboratoire. Rien n'est survendu.

## Les trois vulnérabilités reproduites (pour fixer les idées)

- **CVE-2025-49596** (MCP Inspector) : le proxy accepte des requêtes sans
  jeton. On le prouve par contraste : la version vulnérable traite, la
  corrigée répond 401.
- **CVE-2025-66414** (SDK TypeScript) : pas de protection contre le rebinding
  DNS par défaut ; un Host usurpé passe sur la version vulnérable, est rejeté
  sur la corrigée.
- **CVE-2026-49257** (mcp-pinot) : outils exposés sans authentification ; le
  serveur relaie vers sa base avec ses propres droits (confused deputy).

## Mise à jour (mission 6 : consolidation avant gel)

Depuis la première version de ce document :

- **Discriminateur de confusabilité** : plusieurs protocoles parlent JSON-RPC 2.0
  comme MCP. A2A (Agent2Agent) utilise des méthodes propres, donc aucun risque.
  LSP (Language Server Protocol) partage en revanche la méthode `initialize` :
  la sonde ne compte un `initialize` comme MCP que s'il porte
  `params.protocolVersion` (requis par MCP, absent en LSP). Sans ce garde-fou,
  un `initialize` LSP était pris pour du MCP (corrigé en M6.3).
- **Débit réel** : mesuré sur 862 Mo de vrai trafic, Zeek traite à environ
  180 Mb/s, et notre paquet d'enrichissement ne coûte quasiment rien
  (docs/PERFORMANCES.md). Cela soutient l'argument « Zeek pour le déploiement ».
- **Démonstration en direct** : la chaîne a tourné 30 minutes EN CONTINU (Zeek
  en écoute live, serveurs éphémères qui apparaissent et disparaissent, Neo4j et
  dashboard mis à jour sans intervention), avec mesure du délai requête vers
  alerte (docs/demo/). Preuve que l'outil ne marche pas qu'en rejeu de capture.
- **Négatifs** : deux captures tierces réelles antérieures à MCP (CTU-Normal-32
  et -23) et des négatifs de protocole (geth, rqlite, CouchDB, A2A, LSP) servent
  à compter les faux positifs (docs/EVALUATION.md).

## Mise à jour (mission 7 : évaluation réaliste, comparative, adversariale)

- **Vrais clients MCP** : les mêmes cibles pilotées par les SDK officiels
  (TypeScript 1.23.0, Python 2.3.0), pour montrer que la détection vaut sur le
  trafic réel d'un vrai client, pas seulement sur nos requêtes forgées
  (docs/EVALUATION.md partie 4, datasets/.../clients-reels/).
- **Comparaison** : face à Suricata + ET Open, à Zeek sans notre paquet et à un
  scanner MCP actif, l'apport propre de l'outil (sémantique MCP générique, en
  passif) ressort, et les approches sont complémentaires (docs/COMPARAISON.md).
- **Éphémérité** : actif et passif sont complémentaires. Le scanner actif voit
  qu'un serveur EXISTE, même si personne ne l'appelle, à condition de connaître
  son adresse ; la sonde passive voit ce qu'on en FAIT (qui l'appelle, quels
  outils, et l'attaque elle-même, qui produit du trafic). D'où la recommandation
  d'un déploiement hybride (docs/EXP_EPHEMERITE.md).
- **Évasion** : des techniques d'évasion réellement envoyées (12 en mission 7-bis,
  dont 10 évasions applicables) ; les deux sondes ont des
  angles morts complémentaires ; leur union couvre les cas testés si les deux
  sont déployées, et Zeek seul, corrigé en mission 7-bis, en couvre 8 sur 10
  (docs/BANC_EVASION.md).
- **Modèle de menace** : où la sonde doit être placée pour voir quelque chose,
  et ce qui lui échappe (docs/MODELE_DE_MENACE.md).

## Mise à jour (mission 8 : TLS, débit, gel définitif)

- **Troisième sonde, le journal de proxy inverse.** Le TLS est une enveloppe
  scellée : une sonde réseau ne voit pas l'intérieur. Mais en production, un
  proxy inverse (nginx, Envoy) ouvre souvent cette enveloppe pour la transmettre
  au serveur. Il peut alors noter ce qui est écrit sur l'ÉTIQUETTE, sans lire la
  lettre : la révision 2026-07-28 de MCP recopie la méthode, le nom d'outil et
  la version dans des en-têtes (`Mcp-Method`, `Mcp-Name`,
  `MCP-Protocol-Version`). `analyzer/proxy_parser.py` lit ce journal avec les
  mêmes règles. Il ne note que la PRÉSENCE d'une authentification, jamais sa
  valeur. Limites mesurées : il est trompé par la désynchronisation (il croit
  l'étiquette) et ne voit pas l'époque héritée, dont la méthode n'est que dans
  la lettre (docs/DEPLOIEMENT_PROXY.md, docs/EVALUATION.md partie 6).
- **Débit après correctif** : le paquet Zeek corrigé en 7-bis tient environ 210 à
  220 Mb/s sur le jeu CTU complet, sans surcoût mesurable (docs/PERFORMANCES.md).
- **Kit pour un test humain** : docs/KIT_TEST_HUMAIN.md, à confier à un volontaire.
- **Gel de la version proxy** (tag `v0.9.4-gel-proxy`, renommé par AGRO depuis
  `v1.0-article`) : point de référence pour les scores A de la mission 9. La
  version 1.0.0, gelée pour la rédaction de l'article, viendra à la fin de la
  mission 14 ; d'ici là, toute modification d'une mesure publiée donne un score
  A (avant) et un score B (après).

## Mise à jour (mission 9 : découverte hybride et visibilité sous chiffrement)

L'image du gardien : jusqu'ici, MCP-SENTINEL était une caméra (il regarde passer
le trafic). La mission 9 lui ajoute trois autres sens, et un carnet qui
rassemble ce qu'ils voient.

- **Frapper à la porte : la sonde active** (`analyzer/sonde_active.py`). Elle
  pose UNE question en lecture seule à un candidat (« es-tu un serveur MCP ? »),
  sans jamais entrer ni forcer la serrure : ni appel d'outil, ni jeton. Elle est
  éteinte par défaut et ne frappe qu'aux portes du bâtiment (plages déclarées).
  Elle voit ce que la caméra rate : un serveur chiffré, ou un serveur qui dort
  (docs/SONDE_ACTIVE.md).
- **Lire les plaques : le registre** (`analyzer/registre_mcp.py`). Le nom écrit
  sur l'enveloppe TLS (SNI) et les questions DNS sont comparés aux 30 404 noms
  du registre MCP officiel : un poste qui utilise un service MCP public est
  signalé, sans rien lire du contenu (docs/REGISTRE_MCP.md).
- **Regarder dans les bureaux : l'agent de poste** (osquery). Beaucoup de
  serveurs MCP vivent DANS un poste, sans un seul paquet réseau ; osquery voit
  les fichiers de configuration et les processus (docs/INVENTAIRE_POSTE.md).
- **Le carnet : la fusion** (`analyzer/fusion.py`). Un serveur vu par plusieurs
  sens devient UNE fiche, avec la liste de ceux qui l'ont vu et un niveau de
  confiance (docs/FUSION.md). Le tableau docs/COUVERTURE.md dit, situation par
  situation, quel sens voit quoi.
- **Ce qui n'a pas marché, et qui est écrit** : deviner MCP à la seule FORME du
  trafic chiffré (docs/CLASSIFIEUR_TLS.md : le bon score cachait un biais de
  notre générateur) ; lire le texte clair sur l'hôte par eBPF reste une étude
  (docs/ETUDE_EBPF.md).
- **Envoy testé** au même banc que nginx, et une configuration qui refuse un Host
  inconnu (docs/DEPLOIEMENT_PROXY.md).
- **Des serveurs écrits par d'autres** (M9.6) : dix serveurs tiers du registre,
  pilotés par le client officiel, reconnus par les sondes ; en chemin, trois
  défauts de NOS sondes trouvés et corrigés (docs/SERVEURS_TIERS.md).
- **Du sismographe au médecin : les constats** (M9.7, `analyzer/constats.py`).
  Jusqu'ici, chaque secousse (chaque requête) sonnait l'alarme, même quand la
  porte restait fermée : un client honnête qui suit le parcours OAuth (essai sans
  jeton, refus 401, puis jeton) déclenchait une alerte. Désormais l'analyste reçoit
  un DIAGNOSTIC par (serveur, problème), avec ses preuves. Trois cas : faiblesse
  confirmée du serveur = constat grave sur le SERVEUR ; tentative malveillante
  refusée = alerte modérée sur le POSTE client, serveur sain ; comportement
  normal = rien (inventaire). Les secousses brutes restent enregistrées
  (docs/SEVERITE.md). Le tableau de bord, Neo4j, l'agrégation et les règles Sigma
  parlent désormais en constats. Guide pour écrire sa politique :
  docs/ECRIRE_SA_POLITIQUE.md.

## Mise à jour (mission 9-bis : consolidation des constats)

- **La carte d'identité des serveurs** (9B.5) : quand un serveur dit son nom et sa
  version, ou montre son certificat, MCP-SENTINEL les note. Deux logiciels qui se
  succèdent à la même adresse ne sont plus mélangés dans le même dossier. Mais une
  carte d'identité MCP est DÉCLARATIVE : le serveur l'écrit lui-même (2 serveurs
  tiers sur 8 annonçaient une version fausse).
- **Le registre des produits rappelés** (9B.1) : comme un garagiste qui compare le
  modèle d'une voiture à la liste des rappels du constructeur, on compare le produit
  et la version annoncés à une base publique de vulnérabilités (OSV), figée et datée.
  Une CVE n'est plus jamais collée « au hasard » sur un serveur : seulement si le
  produit et sa version sont identifiés (docs/SEVERITE.md).
- **Le registre d'état civil vers le SIEM** (9B.3) : on n'écrit plus chaque jour que
  quelqu'un existe, seulement sa naissance, ses changements et sa fin : Wazuh reçoit
  un événement par transition de constat, jamais l'état complet recopié.
- **Le péage qui ne s'efface plus** (9B.2) : en direct, chaque tranche de 5 s revoit
  aussi la minute précédente ; une rafale coupée en deux est vue entière.
- **Le nom sur l'enveloppe chiffrée** (9B.6) : en HTTPS, le contenu est illisible,
  mais le nom demandé dans la poignée de main trahit une tentative de rebinding.
- **L'ordre des contrôles** (9B.4) : chaque SDK place ses barrières dans un ordre
  différent (TypeScript lit le JSON avant le jeton, Python vérifie le jeton d'abord) ;
  un refus « Host » ne prouve plus jamais une authentification.
- **Les mots justes** (9B.7) : un poste qui tente un rebinding est « à vérifier,
  souvent victime d'une page piégée », jamais « suspect ».

## Pour aller plus loin

- `docs/ARCHITECTURE.md` : pourquoi deux sondes (Python pour la recherche
  hors-ligne, Zeek pour le déploiement continu) et une seule source de règles,
  avec l'argument de débit et de ressources.
- `docs/EVALUATION.md` : les évaluations (test à l'aveugle, trafic tiers,
  négatifs difficiles, vrais clients, robustesse de la mission 7).
- `docs/COMPARAISON.md`, `docs/EXP_EPHEMERITE.md`, `docs/BANC_EVASION.md`,
  `docs/MODELE_DE_MENACE.md`, `docs/OBJECTIONS_RESTANTES.md` : la mission 7.
- `docs/CONFORMITE.md` : conformité des SDK officiels à la révision 2026-07-28.
- `docs/DEPLOIEMENT_PROXY.md` : déployer la sonde « journal de proxy » devant un
  serveur MCP en TLS.
