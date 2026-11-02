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
