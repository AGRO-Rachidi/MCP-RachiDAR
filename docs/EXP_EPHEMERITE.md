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
  41,6 % des serveurs vivent moins de 0,3 x (fenêtre d'observation), soit la même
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
temps), pas la justesse de nos règles, déjà établie ailleurs (M7.1, corpus).
Lecture M7.3, revue en mission 7-bis : ce résultat ne vaut que si chaque serveur
reçoit du trafic ; voir la sensibilité et la conclusion plus bas.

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

## Validation réelle (mission 7-bis, 7B.1)

### Ce qui a été fait

Une exécution avec de VRAIS conteneurs, comparée serveur par serveur à la
prédiction du modèle pour les MÊMES paramètres.

- Plan produit par le modèle :
  `python scripts/banc_ephemerite.py --plan ... --plan-graine 86 --plan-N 8
  --plan-W 600 --plan-T 90 --plan-delta 90 --plan-taux 0.0333 --plan-fantomes 0.5`.
  8 serveurs sur 600 s : 4 fantômes (aucun trafic), 4 serveurs recevant des
  requêtes au taux de 1 toutes les 30 s ; vie moyenne 90 s ; scanner toutes les
  90 s ; les instants de naissance, mort, requêtes et scans sont figés dans le
  plan (`docs/ephemerite_reelle/plan.json`).
- **Choix de la graine, dit franchement** : la graine 86 a été CHOISIE parmi les
  graines 1 à 399 pour deux raisons : (1) jamais plus de 2 serveurs vivants à la
  fois (contrainte de la machine du labo, qui a planté le jour même) ; (2) les
  quatre cas présents (fantôme vu par l'actif seul, fantôme vu par personne,
  serveur avec trafic vu par les deux, vu par le passif seul). Ce n'est donc PAS
  une estimation de taux de détection : c'est une vérification, serveur par
  serveur, que le modèle prédit ce que fait la vraie chaîne. Ce choix
  n'avantage aucun des deux détecteurs.
- Exécution : `python scripts/ephemerite_reelle.py <plan.json> <dossier>`. Chaque
  serveur est un conteneur de la cible dnsrebind (SDK MCP TypeScript), lancé et
  tué aux instants prévus, avec une IP fixe ; Zeek AVEC notre paquet écoute en
  continu le pont du réseau du labo ; un client légitime (172.20.30.251) envoie
  les requêtes prévues (`tools/list` non authentifié) ; le scanner actif
  (172.20.30.250) passe toutes les 90 s sur les 8 adresses (il les connaît
  toutes : avantage maximal).
- **Scanner actif** : `scripts/scanner_actif_minimal.py`, écrit par nous, même
  principe que `snyk-agent-scan inspect` (connexion, `initialize`, `tools/list`).
  Pourquoi pas l'outil Snyk ici : le réseau du labo n'est pas isolé d'Internet et
  l'outil peut contacter son service ; on reste 100 % local et léger.
- **Piège évité** : le trafic du scanner passe lui aussi devant Zeek. Ses flux
  sont EXCLUS du verdict passif (filtre sur l'IP du client) ; sinon le passif
  « verrait » des serveurs grâce au scanner. 18 alertes Zeek venaient du scanner.
- Analyse : `python scripts/ephemerite_analyse.py docs/ephemerite_reelle`
  (rejouable depuis les fichiers versionnés). Pour chaque serveur et chaque
  détecteur, trois verdicts : PLAN (modèle, instants prévus), RECALCULÉ (même
  modèle sur les instants réels, disponibilité à partir du moment où le serveur
  écrit qu'il écoute), OBSERVÉ (vraie chaîne).

### Résultats (2026-11-02)

| Serveur | Trafic | Vie prévue (s) | Vie réelle joignable (s) | Requêtes réussies | Passif : plan / recalculé / observé | Actif : plan / recalculé / observé |
|---|---|---|---|---|---|---|
| eph1 | fantôme | 332-335 | jamais joignable (vie 2,9 s < démarrage) | 0/0 | non / non / non | non / non / non |
| eph2 | fantôme | 352-386 | 355-386 | 0/0 | non / non / non | oui / oui / oui |
| eph3 | fantôme | 5-12 | 9-12 | 0/0 | non / non / non | non / non / non |
| eph4 | fantôme | 211-301 | 215-301 | 0/0 | non / non / non | oui / oui / oui |
| eph5 | oui | 345-498 | 348-498 | 4/5 | oui / oui / oui | oui / oui / oui |
| eph6 | oui | 319-340 | 325-340 | 0/1 | **oui** / non / non | non / non / non |
| eph7 | oui | 72-103 | 79-103 | 2/3 | oui / oui / oui | oui / oui / oui |
| eph8 | oui | 396-458 | 400-458 | 2/2 | oui / oui / oui | oui / oui / oui |

- **Actif** : plan 5/8, observé 5/8, accord **8/8**.
- **Passif** : plan 4/8, observé 3/8, accord **7/8** ; recalculé 3/8, accord
  recalculé/observé **8/8**.
- Délai mesuré entre la naissance prévue et le moment où le serveur écoute :
  3,4 à 7,1 s (lancement du conteneur, puis démarrage de Node).
- Zeek en direct : 495 paquets reçus, **0 perdu**.

### Lecture

- **Le modèle prédit correctement la vraie chaîne**, à une simplification près :
  il suppose un serveur joignable dès sa naissance. Le seul écart (eph6) en
  vient : son unique requête est arrivée avant que le serveur écoute, a été
  refusée, et le passif n'avait donc rien à voir. Avec la disponibilité réelle,
  l'accord est total pour les deux détecteurs.
- **Le cas où l'actif bat le passif existe en vrai** : les fantômes eph2 et eph4,
  que personne n'appelle, ne sont vus que par le scanner. C'est exactement ce que
  prédit l'analyse de sensibilité à trafic nul.
- **Nuance sur le délai de démarrage** : dans notre rejeu, les requêtes partent à
  l'instant prévu, prêtes ou non. Un vrai client appelle en général un serveur
  APRÈS qu'il est prêt ; le délai de démarrage pénalise donc ici le passif plus
  qu'il ne le ferait en exploitation. On le garde tel quel, sans le corriger.
- **Portée** : une seule exécution, 8 serveurs, un seul type de serveur (SDK
  TypeScript), 10 minutes. C'est une validation du mécanisme, pas une mesure de
  terrain ni un taux. Le nombre de serveurs est borné par la machine (au plus 2
  vivants à la fois).

## Conclusion retenue pour l'article : complémentarité

- **L'actif voit l'existence.** Un scanner qui connaît l'adresse d'un serveur le
  voit même si personne ne l'appelle (fantômes eph2 et eph4 de l'exécution
  réelle ; 61 % au pas T à trafic nul en simulation). Il ne voit rien d'un
  serveur dont il ignore l'adresse.
- **Le passif voit l'usage.** La sonde voit qui appelle le serveur, quels outils
  sont appelés, et l'exploitation elle-même : une attaque produit du trafic,
  qu'elle cible un serveur connu ou non. Elle ne voit rien d'un serveur que
  personne n'appelle.
- **Seuil observé**, en simulation et sous conditions : le passif voit plus de
  serveurs que l'actif au-delà d'environ r·T = 2 (scan au pas T) ou r·T = 1
  (scan au pas 2T), r·T étant le nombre moyen de requêtes reçues pendant une vie
  moyenne. Conditions : durées de vie exponentielles, trafic de Poisson, scanner
  connaissant toutes les adresses d'avance, échelle de temps du labo. Ce seuil
  n'est pas une mesure de terrain.
- **Recommandation : déploiement hybride.** Un inventaire actif périodique des
  serveurs déclarés ou découverts, et une sonde passive continue pour l'usage et
  les attaques. Ni l'un ni l'autre ne suffit seul.

## Troisième détecteur : l'HYBRIDE (mission 9, M9.5)

Détecteur hybride = passif continu OU actif périodique, les deux tournant en
même temps sur les mêmes serveurs. Simulation : même modèle affiné, mêmes
graines ; option `--hybride` de `scripts/banc_ephemerite.py` (sans elle, la
sortie est identique, chiffre pour chiffre, au tableau publié plus haut).
Commande : `python scripts/banc_ephemerite.py --sensibilite --hybride`.

| r·T | Passif | Actif pas T | Actif pas 2T | **Hybride pas T** | **Hybride pas 2T** |
|-----|--------|-------------|--------------|-------------------|--------------------|
| 0 (fantôme) | 0,0 % | 61,3 % | 30,0 % | **61,3 %** [30-80] | **30,0 %** [0-65] |
| 0,1 | 6,1 % | 60,1 % | 27,3 % | 60,6 % | 30,7 % |
| 0,25 | 14,8 % | 59,6 % | 27,6 % | 62,0 % | 37,0 % |
| 0,5 | 25,9 % | 60,5 % | 29,2 % | 66,0 % | 44,6 % |
| 1 | 43,4 % | 60,2 % | 29,3 % | 70,1 % | 55,9 % |
| 2 | 65,3 % | 62,5 % | 30,5 % | 78,3 % | 71,4 % |
| 4 | 79,2 % | 61,7 % | 30,2 % | 84,8 % | 81,3 % |
| 8 | 87,6 % | 60,2 % | 30,4 % | 89,7 % | 88,2 % |

L'hybride domine les deux détecteurs à TOUT niveau de trafic. Le fantôme sans
trafic est couvert par sa composante active, et SEULEMENT par elle : 61,3 % au
pas T, pas 100 %. Un serveur né et mort entre deux passages reste invisible.

**Exécution réelle** (le même passage du 2026-11-02 ; les deux détecteurs y
tournaient simultanément, l'hybride se calcule donc sur ce même passage, sans
nouvelle exécution) : hybride plan 6/8, recalculé 5/8, observé 5/8, accord
plan/observé 7/8. Fantômes vus : passif 0/4, actif 2/4, hybride 2/4. Les deux
fantômes manqués ne pouvaient être vus par AUCUN détecteur (eph1 jamais
joignable, vie de 2,9 s ; eph3 joignable 3 s). Dans ce passage, chaque serveur
vu par le passif l'était aussi par l'actif : l'hybride observé égale l'actif
(5/8). La graine 86 avait été choisie pour couvrir les cas (voir plus haut) :
ce n'est pas une estimation de taux. Sorties : `docs/fusion_m9_5/`.
