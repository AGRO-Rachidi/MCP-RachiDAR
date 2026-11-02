# Expérience : éphémérité des serveurs MCP, actif périodique contre passif continu (M7.3)

Ce document est le PLAN, écrit AVANT de lancer l'expérience (pré-enregistrement).
Les résultats sont ajoutés à la fin, sans réécrire le plan.

## Question

Un scanner ACTIF interroge les serveurs qu'il connaît, à intervalles réguliers.
Une sonde PASSIVE observe le trafic en continu. Face à des serveurs MCP qui
apparaissent et disparaissent vite, laquelle en voit le plus, et avec quel
délai ? On veut une mesure, pas une intuition.

## Motivation empirique (vérifiée)

Padilla, N. (2026), « Exposed by Design: A Dynamic Security Assessment of
Internet-Facing MCP Servers at Scale », arXiv:2608.00150. Mesure de terrain :
**41,6 % des serveurs MCP confirmés disparaissent en moins de 3 jours** entre
deux passages. C'est le seul chiffre d'éphémérité que donne l'article (pas une
distribution complète). Nous l'utilisons comme ANCRAGE : un régime où une
fraction importante des serveurs est de courte durée est réaliste. La
distribution exacte des durées de vie ci-dessous est un CHOIX de modélisation,
pas une donnée tirée de l'article ; c'est une limite assumée.

## Hypothèse centrale du modèle (écrite explicitement, mission 7-bis)

**La sonde passive ne voit un serveur QUE s'il reçoit du trafic pendant sa vie,
sur le segment observé.** Un serveur qui ne reçoit aucune requête pendant sa vie
(serveur fantôme inactif) est INVISIBLE au passif, quelle que soit la qualité
des règles. L'actif, lui, ne dépend pas du trafic : il voit tout serveur vivant
au moment d'un de ses passages, à condition de connaître son adresse.

Le résultat publié plus bas (score A, M7.3) supposait que CHAQUE serveur reçoit
une requête peu après sa naissance. C'est le cas le plus favorable au passif. La
section « Sensibilité au trafic » lève cette hypothèse.

## Dispositif (lab, tout en 127.0.0.1 / mcp-sentinel-net)

- N serveurs MCP éphémères (image légère déjà au lab) démarrés puis arrêtés
  selon une durée de vie tirée au sort. Chaque serveur, tant qu'il vit, reçoit
  au moins une requête MCP d'un client (sinon il n'émet aucun trafic et la
  question « qui le voit » n'a pas de sens). On fixe N (par exemple N = 20).
- Échelle de temps du lab : on COMPRIME l'échelle réelle (jours -> secondes)
  pour que l'expérience tienne en quelques minutes. Les durées de vie sont
  tirées d'une loi exponentielle de moyenne T_vie, calibrée pour qu'environ
  41,6 % des serveurs vivent moins de 0,3 x (fenêtre d'observation) — même
  proportion « courte durée » que l'ancrage de terrain, transposée à l'échelle
  du lab. La transposition d'échelle est explicitement une hypothèse.

## Deux détecteurs, comparés sur le MÊME scénario rejoué

1. PASSIF continu : une sonde (Zeek sur le pont, ou la sonde PCAP sur une
   capture continue) observe tout le trafic pendant toute la fenêtre. Un serveur
   est « détecté » si du trafic MCP le concernant est observé pendant qu'il
   vit.
2. ACTIF périodique : un scanner interroge, tous les Δ secondes, la LISTE des
   serveurs qu'il connaît (on lui donne l'avantage maximal : il connaît toutes
   les adresses à l'avance). Un serveur est « détecté » si au moins un scan
   tombe pendant sa durée de vie. On teste plusieurs Δ (par exemple Δ ∈ {T_vie,
   2·T_vie}) pour montrer la dépendance au rythme de scan.

## Mesures

- Proportion de serveurs détectés, par détecteur (et par Δ pour l'actif).
- Délai jusqu'à la PREMIÈRE détection (temps entre apparition et première
  observation/scan réussi), distribution sur les serveurs détectés.
- Nombre de serveurs MANQUÉS (apparus et disparus entre deux scans) par l'actif.

## Robustesse

- Plusieurs graines fixes (au moins 5), listées dans les résultats.
- On rapporte la DISPERSION (min, médiane, max) entre graines, pas seulement la
  moyenne.
- Comparaison faite D'ABORD avec le code gelé (score A). Aucune correction du
  code de détection n'est attendue (l'expérience ne porte pas sur une règle mais
  sur le paradigme de collecte).

## Limites (écrites d'avance)

- Trafic et serveurs de LABORATOIRE ; échelle de temps comprise ; distribution
  des durées de vie choisie par nous (seul le régime « beaucoup de courte durée »
  est ancré sur l'article). Ce n'est pas une mesure de terrain.
- On DONNE à l'actif un avantage irréaliste (il connaît toutes les adresses) :
  s'il perd quand même des serveurs, c'est une borne BASSE de son handicap réel.
- Le passif suppose que le serveur émet du trafic pendant qu'il vit ; un serveur
  qui ne parle jamais n'est vu par PERSONNE (ni actif sans adresse, ni passif).
  C'est une limite commune, pas un biais en notre faveur.

## Résultats

Exécution : `python scripts/banc_ephemerite.py` (bibliothèque standard, graines
fixes 1 à 7, N = 20, fenêtre W = 100 unités de lab, T_vie ≈ 55,76 calibré pour
que 41,6 % des vies soient < 30, soit l'ancrage arXiv:2608.00150 transposé).
Deux pas de scan testés pour l'actif : Δ = T_vie et Δ = 2·T_vie. Dispersion
donnée en min / médiane / max sur les graines.

### Proportion de serveurs détectés

| Détecteur | min | médiane | max |
|-----------|-----|---------|-----|
| PASSIF continu | 95 % | 100 % | 100 % |
| ACTIF, pas Δ = T_vie | 40 % | 50 % | 70 % |
| ACTIF, pas Δ = 2·T_vie | 15 % | 30 % | 50 % |

### Délai jusqu'à la première détection (unités de lab, sur serveurs détectés)

| Détecteur | min | médiane | max |
|-----------|-----|---------|-----|
| PASSIF continu | 1,00 | 1,00 | 1,00 |
| ACTIF, pas Δ = T_vie | 0,10 | 24,61 | 55,73 |
| ACTIF, pas Δ = 2·T_vie | 42,75 | 64,54 | 111,40 |

### Serveurs manqués par l'actif (nés et morts entre deux scans)

- Δ = T_vie : 64 manqués sur 140 (toutes graines).
- Δ = 2·T_vie : 100 manqués sur 140.

### Lecture

Le passif continu voit presque tous les serveurs qui parlent (95 à 100 %), avec
un délai constant et court (le temps de la première émission). L'actif
périodique, MÊME avec l'avantage irréaliste de connaître toutes les adresses
d'avance, en manque une grande partie (médiane 50 % au pas court, 30 % au pas
lent) parce que beaucoup naissent et meurent entre deux scans, et il ne voit les
survivants qu'après un délai pouvant aller jusqu'à Δ. Ralentir le scan (coût,
discrétion) aggrave nettement l'angle mort. Le passif n'atteint pas tout à fait
100 % : quelques serveurs meurent avant d'avoir émis (vie < délai de première
émission), cas où personne ne les voit. C'est la seule fuite du passif, et elle
est commune aux deux approches.

Portée : ces chiffres mesurent le PARADIGME de collecte (visibilité dans le
temps), pas la justesse de nos règles, déjà établie ailleurs (M7.1, corpus). Ils
confirment l'argument de conception : contre des serveurs éphémères, l'observation
passive continue domine le scan actif périodique.

## Sensibilité au trafic par serveur (mission 7-bis, 7B.1)

### Modèle affiné

Trois changements par rapport au modèle M7.3, chacun justifié :

- **Trafic de Poisson** de taux r par serveur, au lieu d'une émission certaine :
  le passif détecte un serveur si au moins une requête tombe pendant sa vie.
  r = 0 représente le serveur fantôme inactif.
- **Vies tronquées à la fenêtre W**, et scans comptés seulement dans la fenêtre :
  on ne crédite aucun détecteur de ce qu'il verrait après la fin de l'observation.
- **Phase du scanner tirée au hasard** dans [0, Δ) pour chaque graine. Un scanner
  réel n'est pas synchronisé sur le début de l'observation. Un premier essai avec
  une phase nulle donnait 0 % à l'actif de pas 2T (avec Δ > W, il ne passait qu'à
  t = 0, avant toute naissance) : c'était un ARTEFACT de modélisation, constaté et
  corrigé avant publication.

Le modèle M7.3 reste le comportement par défaut du script, pour que le score A
publié reste reproductible à l'identique.

Paramètres : N = 20 serveurs par graine, 50 graines (1 à 50), W = 100,
T = 55,76 (même calibrage que plus haut), Δ ∈ {T, 2T}. Commande :
`python scripts/banc_ephemerite.py --sensibilite --svg docs/figures/ephemerite_sensibilite.svg`.
L'abscisse est r·T, le nombre moyen de requêtes reçues pendant une durée de vie
moyenne.

### Résultats

Proportion groupée sur les 1000 serveurs simulés ; entre crochets, le minimum et
le maximum sur les 50 graines (dispersion).

| r·T | Passif continu | Actif, pas T | Actif, pas 2T |
|-----|----------------|--------------|---------------|
| 0 (fantôme) | 0,0 % [0-0] | 61,3 % [30-80] | 30,0 % [0-65] |
| 0,1 | 6,1 % [0-15] | 60,1 % [35-85] | 27,3 % [0-75] |
| 0,25 | 14,8 % [0-50] | 59,6 % [35-85] | 27,6 % [0-80] |
| 0,5 | 25,9 % [5-50] | 60,5 % [35-85] | 29,2 % [0-60] |
| 1 | 43,4 % [15-65] | 60,2 % [40-90] | 29,3 % [0-85] |
| 2 | 65,3 % [45-90] | 62,5 % [30-85] | 30,5 % [0-65] |
| 4 | 79,2 % [65-100] | 61,7 % [25-75] | 30,2 % [0-70] |
| 8 | 87,6 % [65-100] | 60,2 % [30-90] | 30,4 % [0-65] |

![Taux de détection selon le trafic par serveur](figures/ephemerite_sensibilite.svg)

Contrôle analytique (sans troncature) : pour une vie exponentielle de moyenne T,
P(passif) = r·T / (1 + r·T) et P(actif, pas Δ) = (T/Δ)(1 − e^(−Δ/T)), soit 63 %
pour Δ = T et 43 % pour Δ = 2T. La simulation est un peu en dessous (61 % et
30 %) parce que les vies et les scans sont tronqués à la fenêtre ; l'ordre de
grandeur concorde.

### Lecture honnête : l'actif BAT le passif quand le trafic est rare

- **À trafic nul, le passif ne voit RIEN** (0 %) et l'actif voit 61 % (pas T) ou
  30 % (pas 2T) des serveurs. Un serveur MCP déployé puis oublié, que personne
  n'appelle, est exactement le cas où le scan actif est supérieur. C'est un vrai
  angle mort de notre approche, pas un détail.
- **Croisement** : le passif dépasse l'actif de pas T à partir de r·T ≈ 2 (entre 1
  et 2 requêtes par vie moyenne), et l'actif de pas 2T à partir de r·T ≈ 1. En
  dessous, l'actif gagne.
- **Au-dessus**, le passif domine et l'écart grandit avec le trafic (88 % contre
  60 % à r·T = 8). Le résultat M7.3 (95 à 100 %) correspond à la limite r·T très
  grand ; il était donc OPTIMISTE pour des serveurs peu sollicités.
- **Conséquence de conception** : le passif voit les serveurs qui SERVENT
  (justement ceux qui exposent des données ou des outils), l'actif voit aussi
  ceux qui dorment, mais seulement s'il connaît leur adresse. Les deux sont
  complémentaires ; aucun ne domine dans tous les régimes. On le dit tel quel
  dans l'article.
