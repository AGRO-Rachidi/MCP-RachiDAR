# Passage à l'échelle et ressources (M4.3)

Argument central du projet : viser un SOC à ressources limitées. Il faut donc
chiffrer ce que l'outil consomme, de façon reproductible, sur un matériel
décrit. Ce document donne la méthode, le matériel, les résultats et leurs
limites. Rejouer : `PYTHON=~/anaconda3/bin/python python3 scripts/mesurer_ressources.py`.

> **RECTIFICATIF (2026-12-11).** Les débits de Zeek publiés plus bas (M5.6, M6.1, M8.1) ne
> comptent PAS l'écriture des journaux : le banc ne laissait pas Zeek les écrire. Chiffre à
> retenir : **environ 175 Mb/s** avec le paquet, surcoût indiscernable du bruit. Détail en fin
> de document.

## Ce qui a changé (lecture en flux)

Avant M4.3, la sonde PCAP chargeait tout le fichier en mémoire (`rdpcap`),
puis gardait tous les segments jusqu'à la fin : la mémoire croissait avec la
taille de la capture. Depuis M4.3, elle lit en flux (`PcapReader`) et
réassemble, analyse puis LIBÈRE chaque connexion TCP dès qu'elle se ferme
(RST, ou FIN des deux côtés) ou devient inactive (120 s de temps de capture).
La mémoire dépend alors du nombre de connexions simultanées, pas de la taille
du fichier. La colonne « ancienne lecture » du tableau mesure l'écart.

## Matériel et méthode

- Matériel : relevé automatiquement en tête du tableau (processeur, nombre de
  fils, RAM, noyau, version de Python).
- Captures de mesure : faute de gros volumes de trafic MCP réel, les trois
  captures réelles du corpus v1 sont AMPLIFIÉES (copies avec horodatages
  décalés et adresse IP client réécrite, pour former des connexions
  distinctes). Le contenu MCP reste octet pour octet celui des captures
  réelles. Ces fichiers servent à mesurer des RESSOURCES, jamais à évaluer la
  détection. Contrôle : la capture x10 produit exactement dix fois les
  alertes de requête de la capture d'origine.
- Mesures : chaque taille est mesurée en plusieurs répétitions ; on publie la
  médiane et l'étendue [min-max]. Sonde PCAP : `/usr/bin/time -v` (temps
  écoulé, mémoire résidente maximale). Zeek : temps mesuré dans le conteneur,
  mémoire maximale du cgroup (`memory.peak`, qui inclut le cache de pages du
  fichier lu, donc un majorant).

## Résultats

Matériel : Intel(R) Core(TM) i5-4210M CPU @ 2.60GHz, 4 fils, 7.2 Go de RAM, Linux 7.0.0-38-generic, Python 3.12.4
Date : 2026-10-29 22:04 ; 3 répétitions, médiane [min-max]. Ajout du débit en
Mb/s (M5.6). Remplace la mesure du 2026-10-27 (captures de base légèrement plus
nombreuses depuis le corpus v1.1, d'où des comptes un peu plus élevés).

| Facteur | Paquets | Taille (Mo) | Sonde PCAP : temps (s) | paquets/s | Mb/s | mémoire max (Mo) | Ancienne lecture rdpcap : mémoire (Mo) | Zeek : temps (s) | paquets/s | Mb/s | mémoire max (Mo) |
|---|---|---|---|---|---|---|---|---|---|---|---|
| x10 | 5,640 | 0.9 | 2.6 [2.5-2.6] | 2,195 | 3.1 | 78 [78-78] | 101 | 3.0 [2.2-4.4] | 1,896 | 2.7 | 121 [100-179] |
| x100 | 56,400 | 9.5 | 15.7 [15.7-15.9] | 3,583 | 5.0 | 95 [95-95] | 354 | 3.7 [3.6-7.2] | 15,167 | 21.3 | 91 [91-168] |
| x1000 | 564,000 | 94.6 | 151.7 [147.9-161.3] | 3,717 | 5.2 | 266 [266-266] | non mesurée (risque de saturation) | 32.6 [30.9-35.2] | 17,308 | 24.3 | 172 [91-221] |

(Fichier source : mesures/resultats.md, non versionné car regénérable.)

## Lecture et limites

- La lecture en flux supprime le poste de mémoire qui dominait : garder tous
  les paquets du fichier. La colonne « ancienne lecture » le montre, 354 Mo
  rien que pour charger le x100 (contre 95 Mo pour toute la sonde en flux) ;
  elle n'est pas mesurée aux grandes tailles pour ne pas saturer la machine
  de 7,2 Go (condition d'arrêt de la mission).
- La mémoire de la sonde en flux n'est PAS constante : 78, 95 puis 266 Mo de
  x10 à x1000. Elle croît avec le nombre de FLUX et de SERVEURS distincts
  observés, car la sonde garde pour toute l'analyse un état par flux et par
  serveur (fenêtres de fréquence, codes de réponse, inventaire, hôtes vus).
  Dans ces captures amplifiées, chaque copie forge des clients distincts, donc
  ce nombre croît avec la taille (266 Mo à l'échelle x1000). Sur un vrai
  réseau, cet état est borné par le nombre de clients et de serveurs MCP
  réels, pas par le volume de trafic. Réduire cet état (fenêtres glissantes
  purgées, inventaire borné) est un travail futur si la cardinalité devient
  trop grande.
- Débit (M5.6). Deux unités : paquets/s et Mb/s. La sonde PCAP tient environ
  3,7 k paquets/s et 5 Mb/s à l'échelle (Python, analyse riche) ; Zeek environ
  17 k paquets/s et 24 Mb/s. Les deux chiffres sont des bornes BASSES : sur du
  trafic réel, une grande part des paquets n'est pas du HTTP vers un endpoint
  MCP et est écartée plus tôt que dans ces captures saturées de MCP. Aux très
  petites tailles (x10), Zeek paraît lent (coût fixe de démarrage du conteneur
  et du moteur), ce qui disparaît dès que le volume grandit.
- Zeek est plus rapide (C++), mais la comparaison n'est pas à armes égales :
  la sonde PCAP produit directement les alertes et le graphe, là où Zeek ne
  fait ici que produire les journaux ; l'analyse des journaux Zeek par
  `zeek_parser.py` n'est pas comptée dans la colonne Zeek.
- Mesures prises sur une machine partagée (d'autres conteneurs tournaient) :
  les chiffres absolus sont indicatifs, les ORDRES DE GRANDEUR et l'écart
  avant/après lecture en flux sont le résultat à retenir.
- Le trafic est de laboratoire, amplifié par copie : il ne reproduit pas la
  diversité ni le bruit d'un vrai réseau. Une mesure sur trafic tiers figure
  en docs/EVALUATION.md (M4.4).

## Débit réel sur le jeu CTU complet (M6.1, 2026-10-30)

Objection de M5.6 : le « 24 Mb/s » annoncé pour Zeek venait de petites captures
AMPLIFIÉES, où le coût FIXE (démarrage du conteneur, init de Zeek) dominait le
temps. Mesure refaite ici sur le jeu CTU-Normal-32 COMPLET (862 264 590 octets
de vrai trafic), avec le coût fixe exclu :

- temps pris À L'INTÉRIEUR du conteneur (démarrage Docker exclu) ;
- moins un PASSAGE À VIDE (même commande sur une capture de 8 Ko) pour retirer
  l'init de Zeek et ne garder que le traitement ;
- trois répétitions, médiane. Script : `scripts/mesurer_debit_reel.sh`.
  Matériel : Intel i5-4210M (2014), 7,2 Go, machine partagée (Wazuh actif).

| Sonde / config | Temps de traitement (s) | Débit (Mb/s) | Pic mémoire (Mo) |
|----------------|-------------------------|--------------|------------------|
| Zeek seul (scripts par défaut) | 38,8 | 177,8 | 492 |
| Zeek + paquet zeek-mcp-sentinel | 37,7 | 182,9 | 562 |
| Sonde PCAP (Python) | 634 | 10,9 | 123 |

Lecture :

- Zeek traite le vrai trafic à environ 180 Mb/s (un run indépendant, non
  retenu ici car concurrent, a donné 231 Mb/s ; la machine est partagée, d'où
  une variabilité de l'ordre de +/- 30 %). C'est un ORDRE DE GRANDEUR au-dessus
  des 24 Mb/s, et au-dessus de 100 Mb/s.
- SURCOÛT de notre paquet : NON MESURABLE à la précision de notre banc (l'écart
  Zeek seul / Zeek + paquet, -3 % ici et +1 % sur un autre run, est plus petit
  que la variabilité d'environ 30 % de la mesure), pour environ +70 Mo de
  mémoire [CORRIGÉ en M9.0 : ce +70 Mo était un artefact du cache de la capture,
  facturé au conteneur ; le surcoût mémoire réel du paquet est d'environ +1 Mo,
  voir « Ce que mesurait la mémoire de Zeek » plus bas]. L'analyse des 4 premiers Ko du corps reste négligeable devant le
  traitement HTTP de base de Zeek. Conclusion prudente : enrichir Zeek pour MCP
  n'a pas de coût de débit décelable à cette échelle de mesure.
- La sonde Python tient environ 11 Mb/s : prévue pour l'enquête hors-ligne et
  comme implémentation de référence, pas pour la dorsale d'un grand réseau.
- Débits = bornes basses d'un matériel ancien ; sur du vrai trafic, une partie
  des paquets n'est pas du HTTP vers un endpoint MCP et est écartée tôt.

## Débit après le correctif Zeek de la mission 7-bis (M8.1, 2026-11-03)

Le paquet `zeek-mcp-sentinel` a changé en mission 7-bis (`v0.9.3-gel-article` :
décodage des échappements JSON, choix de la clé `method` du niveau racine,
tampon conservé jusqu'à la fin du corps). Son débit est remesuré ici avec
EXACTEMENT le protocole de M6.1 : même capture CTU-Normal-32 complète
(862 264 590 octets, empreinte SHA-256 vérifiée), temps pris dans le conteneur,
passage à vide soustrait, trois répétitions, médiane. Seul ajout au script :
l'affichage de chaque répétition (`SANS_PYTHON=1` saute la sonde Python,
inchangée depuis M6.1). Conditions : Zeek 9.0.0, Intel i5-4210M, navigateur
fermé, Wazuh actif (comme en M6.1). Code mesuré : commit `ad10245` (branche
mission-8, paquet identique à `v0.9.3-gel-article`).

Deux campagnes complètes, la seconde avec le détail par répétition :

| Campagne | Configuration | Débit médian (Mb/s) | Étendue sur 3 répétitions (Mb/s) | Pic mémoire (Mo) |
|---|---|---|---|---|
| 1 | Zeek seul | 219,6 | non relevée | 128 |
| 1 | Zeek + paquet corrigé | 215,5 | non relevée | 108 |
| 2 | Zeek seul | 209,9 | 208,0 à 222,5 | 108 |
| 2 | Zeek + paquet corrigé | 219,7 | 216,0 à 219,7 | 108 |

Lecture :

- **Surcoût du paquet corrigé : non mesurable.** L'écart entre les deux
  configurations change de signe d'une campagne à l'autre (paquet 2 % plus lent,
  puis 5 % plus rapide), et l'étendue avec paquet tient à l'intérieur de celle
  sans paquet. Le parcours caractère par caractère ajouté en 7-bis ne se
  déclenche qu'en présence de deux clés `method`, ce qui n'arrive pas dans ce
  trafic tiers. La conclusion de M6.1 tient après le correctif.
- **Débit** : environ 210 à 220 Mb/s, au-dessus des environ 180 Mb/s de M6.1.
  Différence attribuée à la charge de la machine (ici navigateur fermé, PC au
  repos), sans autre preuve : c'est la même machine partagée.
- **Mémoire** : 108 Mo, contre 492 à 562 Mo en M6.1 avec le même script et les
  mêmes données. Écart NON expliqué au moment de M8.1 [EXPLIQUÉ en M9.0 : ces
  chiffres sont le pic du CONTENEUR, qui inclut le cache de la capture selon
  qui l'a lue en premier ; la mémoire du processus Zeek est stable, environ
  160 Mo ; voir la section M9.0 plus bas].
- **Anomalie de la campagne 1** : passage à vide médian de 3,5 s pour Zeek seul,
  contre 0,5 s partout ailleurs (effet probable de cache froid au premier
  lancement). La campagne 2, sans cette anomalie, est celle à retenir.

Sorties brutes : `mesures/m8.1/` (non versionné). Script :
`SANS_PYTHON=1 bash scripts/mesurer_debit_reel.sh`.

## Ce que mesurait la « mémoire de Zeek » : écart expliqué et protocole corrigé (M9.0, 2026-11-09)

### Le problème

Le pic mémoire publié pour Zeek valait 492 à 562 Mo en M6.1 et 108 à 128 Mo en
M8.1, avec le même script et les mêmes données. Le script lisait
`memory.peak` du CGROUP du conteneur. Ce compteur additionne tout ce qui est
facturé au conteneur, dont le CACHE DES FICHIERS lus. Sous Linux (cgroup v2), une
page de cache est facturée au PREMIER groupe qui la charge : si la capture de
862 Mo est déjà en cache (lue avant par l'hôte ou un autre conteneur), le
conteneur Zeek ne la paie pas ; sinon, il la paie.

### L'expérience

`scripts/mesurer_memoire_zeek.sh` mesure, pour chaque passage, le pic de mémoire
résidente du PROCESSUS zeek (`VmHWM`, lu dans `/proc`), `memory.peak` du
conteneur et sa composition (cache de fichiers). Deux états du cache de la
capture : FROID (vidé juste avant par `posix_fadvise(DONTNEED)`, sans droits
root, vérifié par `fincore`) et CHAUD (déjà chargé par le passage précédent).
Trois répétitions par état et par configuration. Sortie brute :
`docs/memoire_m9_0/memoire_zeek.txt`.

| Configuration | Cache de la capture | `VmHWM` du processus zeek (Mo) | `memory.peak` du conteneur (Mo) | dont cache de fichiers (Mo) |
|---|---|---|---|---|
| Zeek seul | froid (3 passages) | 155 à 158 | 635 à 874 | 526 à 760 |
| Zeek seul | partiellement chaud (458 à 619 Mo en cache) | 160 | 516 à 691 | 402 à 578 |
| Zeek + paquet | froid (3 passages) | 160 à 161 | 976 à 986 | 862 à 872 |
| Zeek + paquet | entièrement chaud (862 Mo en cache) | 160 | 114 | 0 |

### Explication

- La mémoire du processus Zeek est STABLE : environ 155 à 161 Mo dans tous les
  cas, avec ou sans notre paquet.
- Le pic du conteneur varie de 114 à 986 Mo pour un même Zeek : la différence
  est le cache de la capture, facturé ou non selon qui l'a lue en premier.
  Avec seulement 2 à 4 Go libres sur la machine, une partie du cache est aussi
  chassée entre deux passages, d'où les valeurs intermédiaires.
- M6.1 (492 à 562 Mo) : capture lue à froid ou presque par le conteneur. M8.1
  (108 à 128 Mo) : capture déjà en cache, car l'empreinte SHA-256 du fichier
  venait d'être vérifiée depuis l'hôte. Les deux chiffres étaient exacts, mais
  ils mesuraient l'état du cache, pas Zeek.

### Correction du protocole, et chiffre publié découvert faux

`scripts/mesurer_debit_reel.sh` publie désormais `mémoire_zeek` = `VmHWM` du
processus (pic de mémoire résidente, la même métrique que `/usr/bin/time` pour
la sonde PCAP), et n'affiche plus `memory.peak` qu'à titre indicatif.

| Chiffre publié | Score A (ancienne métrique : pic du conteneur) | Score B (pic résident du processus zeek) |
|---|---|---|
| Mémoire de Zeek seul | 492 Mo (M6.1) ; 108 à 128 Mo (M8.1) | 155 à 160 Mo |
| Mémoire de Zeek + paquet | 562 Mo (M6.1) ; 108 Mo (M8.1) | 160 à 161 Mo |
| Surcoût mémoire du paquet | **environ +70 Mo (M6.1) : FAUX**, artefact de cache | environ +1 Mo, dans le bruit (passage de validation : 160 contre 161 Mo) |

Le « +70 Mo » publié en M6.1 (PERFORMANCES.md et ARCHITECTURE.md) était un
artefact : il comparait deux états de cache différents. Il est corrigé ici et
signalé dans le JOURNAL. Le débit, lui, n'est pas concerné (temps mesuré et
corrigé du passage à vide, sans lien avec la mémoire).

Validation du script corrigé (un seul passage, `REPS=1`, machine non au repos :
chiffres de débit NON publiables) : `mémoire_zeek` = 160 Mo (seul) et 161 Mo
(avec paquet) ; pic du conteneur 109 Mo (capture déjà en cache).

### Portée et limites

- `VmHWM` compte toutes les pages résidentes du processus, y compris le code de
  Zeek et ses bibliothèques. C'est la définition habituelle du « pic de mémoire
  résidente » ; elle est stable d'un passage à l'autre, ce que n'est pas le pic
  du conteneur.
- Une seule capture (CTU-Normal-32), une seule machine. La mémoire de Zeek
  dépend du nombre de connexions suivies en même temps, donc du trafic.

## Rectificatif : débit de Zeek avec ses journaux (2026-12-11)

### Le défaut (règle 8)

Les trois bancs lançaient Zeek sous un compte ordinaire dans un dossier `/out` créé par Docker
en `root` et non inscriptible. Zeek analysait tout le trafic mais n'écrivait AUCUN journal, et
le script envoyait ses erreurs vers `/dev/null`. Constaté le 2026-12-11 ; les options étant les
mêmes depuis M5.6, les mesures antérieures sont tenues pour fausses de la même façon. Les
analyses du corpus ne sont pas touchées : elles écrivent dans un dossier monté.
Corrigé (`mode=1777`) ; `mesurer_debit_reel.sh` refuse désormais de donner un chiffre sans journal.

### Second défaut de méthode

« Zeek seul » passait toujours en premier : un effet d'ordre pouvait imiter un surcoût.
`scripts/mesurer_surcout_zeek.sh` alterne l'ordre à chaque tour.

### Résultats (CTU-Normal-32, 862 Mo, 6 tours, capture en cache, démarrage de Zeek compris)

| Configuration | Durée médiane (s) | Étendue (s) | Débit médian (Mb/s) | Processeur médian (s) |
|---|---|---|---|---|
| Zeek seul | 39,1 | 37,1 à 40,8 | 176,5 | 40,7 |
| Zeek + paquet de v0.10-article | 40,2 | 37,6 à 40,9 | 171,6 | 41,9 |
| Zeek + paquet actuel | 39,4 | 37,7 à 40,8 | 175,1 | 41,2 |

17 259 lignes dans `http.log` à chaque passage. Écart du paquet actuel avec Zeek seul, par tour :
0,0 ; +6,5 ; +2,5 ; +0,3 ; -2,4 ; -0,7 % en durée (médiane +0,2 %) ; médiane +1,0 % en temps
processeur. Le surcoût reste **indiscernable du bruit**.

| Mesure | A (publié) | B |
|---|---|---|
| Débit de Zeek avec le paquet | 210 à 220 Mb/s | 175 Mb/s |
| Mémoire du processus Zeek | 155 à 161 Mo | 161 Mo (journaux écrits) |

L'ancien banc, réparé mais en ordre fixe, donne 207 puis 193 Mb/s (7 % d'écart), démarrage
soustrait : c'est pourquoi l'ordre tournant est retenu.
Sorties brutes : `mesures/m10/remesure/` (non versionné).
