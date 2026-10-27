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
Date : 2026-10-27 22:46 ; 3 répétitions, médiane [min-max]

| Facteur | Paquets | Taille (Mo) | Sonde PCAP : temps (s) | paquets/s | mémoire max (Mo) | Ancienne lecture rdpcap : mémoire (Mo) | Zeek : temps (s) | paquets/s | mémoire max (Mo) |
|---|---|---|---|---|---|---|---|---|---|
| x10 | 4,840 | 0.8 | 2.6 [2.5-2.6] | 1,862 | 78 [78-78] | 97 | 0.8 [0.8-0.8] | 5,831 | 91 [90-91] |
| x100 | 48,400 | 8.4 | 14.8 [14.4-14.8] | 3,270 | 92 [92-92] | 315 | 3.2 [3.2-3.3] | 14,966 | 91 [91-91] |
| x1000 | 484,000 | 83.8 | 133.7 [125.8-137.1] | 3,621 | 224 [223-224] | non mesurée (risque de saturation) | 28.1 [28.1-30.8] | 17,226 | 91 [91-91] |

(Fichier source : mesures/resultats.md, non versionné car regénérable.)

## Lecture et limites

- La lecture en flux supprime le poste de mémoire qui dominait : garder tous
  les paquets du fichier. La colonne « ancienne lecture » le montre, 315 Mo
  rien que pour charger le x100 (contre 92 Mo pour toute la sonde en flux) ;
  elle n'est pas mesurée aux grandes tailles pour ne pas saturer la machine
  de 7,2 Go (condition d'arrêt de la mission).
- La mémoire de la sonde en flux n'est PAS constante : 78, 92 puis 224 Mo de
  x10 à x1000. Elle croît avec le nombre de FLUX et de SERVEURS distincts
  observés, car la sonde garde pour toute l'analyse un état par flux et par
  serveur (fenêtres de fréquence, codes de réponse, inventaire, hôtes vus).
  Dans ces captures amplifiées, chaque copie forge des clients distincts, donc
  ce nombre croît avec la taille : 224 Mo pour environ 42 000 flux. Sur un
  vrai réseau, cet état est borné par le nombre de clients et de serveurs MCP
  réels, pas par le volume de trafic. Réduire cet état (fenêtres glissantes
  purgées, inventaire borné) est un travail futur si la cardinalité devient
  trop grande.
- Le débit (paquets par seconde) est une borne BASSE : sur du trafic réel,
  une grande part des paquets n'est pas du HTTP vers un endpoint MCP et est
  écartée plus tôt que dans ces captures saturées de MCP.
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
