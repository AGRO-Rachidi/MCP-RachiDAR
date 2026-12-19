# Démonstration en continu (M6.5, améliorée en M6.7)

Preuve que MCP-RachiDAR fonctionne EN DIRECT (pas sur un PCAP figé) et sans
intervention. Reproductible : `bash scripts/demo_continue.sh [duree_secondes]`
(défaut 1800 = 30 min). Zeek écoute l'interface du réseau mcp-sentinel-net ;
un générateur alterne trafic normal, attaques et un serveur ÉPHÉMÈRE ; une
boucle lit les journaux Zeek, en tire les alertes, peuple Neo4j ; le dashboard
reflète l'inventaire et les alertes.

## M6.7 : deux correctifs de pipeline (détection inchangée, gelée)

1. Lecture INCRÉMENTALE des journaux Zeek : la boucle ne traite que les
   nouvelles lignes (position mémorisée, rotation gérée), au lieu de ré-analyser
   tout le journal cumulatif à chaque cycle.
2. AGRÉGATION des alertes par (serveur, type, fenêtre de 60 s) avec compteur,
   première et dernière occurrence (endpoint /api/alertes_agregees ; noeud
   Alerte agrégé dans Neo4j). Le détail par requête reste consultable.

## Résultats mesurés (run de 30 minutes)

Latence requête -> alerte (12 échantillons avant, 9 après ; `latences.csv`) :

| | médiane | min | max | tendance |
|---|---|---|---|---|
| AVANT (ré-analyse complète à chaque cycle) | ~50 s | 10,6 s | 92,3 s | CROISSANTE |
| APRÈS (lecture incrémentale, M6.7.1) | 28,8 s | 15,7 s | 43,7 s | BORNÉE |

La lecture incrémentale supprime la croissance de la latence (plafond 92 -> 44 s).
La latence résiduelle (environ 29 s) est dominée par le tampon de journalisation
de Zeek en direct et la période de 5 s de la boucle, pas par le volume accumulé.

**Correction (M9.7, chiffre publié faux).** Le nombre « 2949 alertes brutes »
ci-dessous, et donc la réduction « environ 97 % », sont FAUX. Depuis M6.7.1
(commit 002ea1b), la boucle de la démo recopiait à chaque cycle le fragment
ENTIER dans le journal cumulatif, alors que l'analyseur AJOUTE au fichier sans
le vider : chaque événement était recopié à tous les cycles suivants, puis une
fois de plus par le passage final. Mesuré sur la démo de M9.7 avec le même
script : 5 677 lignes pour 152 événements uniques. Le journal brut de M6.7
(non versionné) a été écrasé : le vrai nombre de M6.7 n'est pas recalculable.
Les 83 groupes sont probablement justes (les copies portent le même horodatage
et tombent dans le même groupe), leurs compteurs sont faux. Les latences
ci-dessus ont PROBABLEMENT été dégradées par le même défaut : le fragment qui
grossissait était aussi renvoyé en entier à Neo4j à chaque cycle, ce qui
allongeait la boucle. Médianes mesurées : 28,8 s (M6.7), 22,8 s (M9.7 avant
correction), 9,0 s (M9.7 après, 16 échantillons, 5,2 à 18,6 s). Lien de cause
NON démontré (la charge de la machine diffère d'un jour à l'autre). Défaut corrigé en M9.7
(`scripts/lib_demo_pipeline.sh`, test `tests/test_demo_pipeline.py`) ; mesure
refaite : voir docs/EVALUATION.md, M9.7.

Agrégation des alertes sur la démo (M6.7.2), chiffres d'origine conservés pour
la traçabilité :

| | nombre |
|---|---|
| Alertes BRUTES (une par requête) | ~~2949~~ (FAUX, voir la correction) |
| Groupes AGRÉGÉS (serveur, type, fenêtre 60 s) | 83 |

Réduction ~~d'environ 97 %~~ (FAUSSE, voir la correction). Chaque groupe porte le compteur et les première et
dernière occurrences (voir `etat-live-alertes-agregees.json`).

## Artefacts

- `latences.csv` : latence requête -> alerte du run (après).
- `etat-live-alertes-agregees.json` : sortie réelle de l'API agrégée sur le
  journal de la démo (83 groupes ; le total de 2949 brutes est FAUX, voir la correction).
- `dashboard-gabarit.html` : page du dashboard (gabarit ; données chargées par
  API JS). Faute de navigateur sans tête sur la machine, la preuve d'état est en
  JSON, pas en image.

## Note sur `dashboard-gabarit.html` (audit du 2026-12-19)

Ce fichier est une copie FIGÉE du tableau de bord d'octobre 2026 (M6.5), gardée comme preuve. Il
cite encore `analyzer/neo4j_peupler_v2.py`, qui n'existe plus : la commande actuelle est
`analyzer/neo4j_peupler.py`, appelée par `./mcp-rachidar`. La preuve n'est pas retouchée.
