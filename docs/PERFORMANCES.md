# Passage à l'échelle et ressources (M4.3)

Argument central du projet : viser un SOC à ressources limitées. Il faut donc
chiffrer ce que l'outil consomme, de façon reproductible, sur un matériel
décrit. Ce document donne la méthode, le matériel, les résultats et leurs
limites. Rejouer : `PYTHON=~/anaconda3/bin/python python3 scripts/mesurer_ressources.py`.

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
  mémoire. L'analyse des 4 premiers Ko du corps reste négligeable devant le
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
  mêmes données. Écart NON expliqué (piste non vérifiée : la comptabilisation,
  par le cgroup, du cache et du système de fichiers en mémoire où Zeek écrit
  ses journaux). Ne pas comparer les pics mémoire entre les deux campagnes.
- **Anomalie de la campagne 1** : passage à vide médian de 3,5 s pour Zeek seul,
  contre 0,5 s partout ailleurs (effet probable de cache froid au premier
  lancement). La campagne 2, sans cette anomalie, est celle à retenir.

Sorties brutes : `mesures/m8.1/` (non versionné). Script :
`SANS_PYTHON=1 bash scripts/mesurer_debit_reel.sh`.
