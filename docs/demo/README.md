# Démonstration en continu (M6.5, améliorée en M6.7)

Preuve que MCP-SENTINEL fonctionne EN DIRECT (pas sur un PCAP figé) et sans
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

Agrégation des alertes sur la démo (M6.7.2) :

| | nombre |
|---|---|
| Alertes BRUTES (une par requête) | 2949 |
| Groupes AGRÉGÉS (serveur, type, fenêtre 60 s) | 83 |

Réduction d'environ 97 %. Chaque groupe porte le compteur et les première et
dernière occurrences (voir `etat-live-alertes-agregees.json`).

## Artefacts

- `latences.csv` : latence requête -> alerte du run (après).
- `etat-live-alertes-agregees.json` : sortie réelle de l'API agrégée sur le
  journal de la démo (2949 brutes -> 83 groupes).
- `dashboard-gabarit.html` : page du dashboard (gabarit ; données chargées par
  API JS). Faute de navigateur sans tête sur la machine, la preuve d'état est en
  JSON, pas en image.
