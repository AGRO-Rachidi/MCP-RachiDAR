# Proposition d'évaluation de MCP-SENTINEL (à discuter)

Statut : proposition de protocole, NON implémentée. Ce document distingue
clairement ce que le dépôt fait déjà (validation fonctionnelle sur trafic
interne) de ce qui resterait à faire pour une vraie évaluation de performance.

## 1. Pourquoi ce document

La validation actuelle (`tests/validation_detection.py`, `docs/` et le PCAP de
démonstration) repose sur un trafic que nous avons fabriqué et étiqueté
nous-mêmes. C'est utile pour vérifier le comportement et éviter les
régressions, mais cela ne mesure pas la performance de l'outil sur du trafic
réel : il n'y a ni diversité, ni surprises, ni faux positifs naturels. Une
évaluation crédible pour une publication demande du trafic tiers et une vérité
terrain indépendante. Ce document propose un protocole pour y parvenir.

## 2. Baseline comportementale

Avant de mesurer la détection, il faut caractériser le trafic MCP normal, afin
de distinguer l'anormal. Proposition :

- Collecter, sur une période définie, le trafic MCP légitime d'un
  environnement de référence (agents authentifiés, serveurs correctement
  configurés).
- Construire une baseline : méthodes MCP observées, fréquence des appels par
  agent, outils réellement invoqués, en-têtes d'authentification présents,
  répartition horaire.
- Définir des seuils à partir de cette baseline plutôt qu'en dur (le seuil
  actuel de fréquence anormale, 8 appels en 10 s, est arbitraire et devra être
  dérivé de données réelles).

## 3. Sources de données possibles

Aucune de ces sources n'est encore utilisée ; chacune a des contraintes.

- Captures publiques de trafic (datasets réseau académiques). Avantage :
  reproductible et partageable. Limite : le trafic MCP y est rare ou absent.
- Trafic MCP généré par des bancs d'essai publics (par exemple des suites de
  test MCP). Avantage : réaliste côté protocole. Limite : reste du trafic
  fabriqué, pas du trafic de production.
- Trafic d'un déploiement MCP réel et consenti (laboratoire d'une organisation
  partenaire). Avantage : le plus crédible. Limite : accès, confidentialité,
  anonymisation nécessaires.

Contrainte transverse : séparer strictement le trafic que NOUS générons du
trafic tiers, et ne jamais présenter l'un pour l'autre.

## 4. Vérité terrain (étiquetage)

- L'étiquetage doit être INDÉPENDANT de l'outil évalué, sinon la mesure est
  circulaire. Options : étiquetage manuel par un analyste, ou étiquetage dérivé
  de la configuration connue des serveurs (un serveur sans auth est connu comme
  tel à la source).
- Documenter le critère d'étiquetage et le taux d'accord entre annotateurs si
  plusieurs personnes étiquettent.
- Conserver les captures et les étiquettes pour que l'évaluation soit rejouable.

## 5. Métriques

- Par classe et agrégées : précision, rappel, F1, taux de faux positifs.
- Courbe précision/rappel si un seuil est réglable (fréquence anormale, TLS).
- Important pour un SOC : le taux de faux positifs à volume réaliste, car c'est
  lui qui détermine la charge d'alertes supportable.
- Donner les intervalles de confiance, pas seulement des points.

## 6. Biais et menaces à la validité

- Biais de fabrication : si le trafic de test est produit par les mêmes
  hypothèses que les règles, la performance est surestimée.
- Biais de rareté : les classes d'attaque sont rares ; un jeu équilibré
  artificiellement ne reflète pas la réalité (prévalence très faible).
- Biais de chiffrement : en HTTPS, la détection repose sur les métadonnées TLS
  seules ; l'évaluation doit traiter séparément le trafic clair et chiffré.
- Biais d'environnement : une baseline apprise sur un site ne se transfère pas
  forcément à un autre.
- Dérive : le protocole MCP évolue ; une évaluation est datée.

## 7. Ce que cela impliquerait pour le dépôt

- Un jeu de données d'évaluation versionné séparément ou référencé (pas de
  données sensibles dans le dépôt public).
- Un script d'évaluation distinct de `tests/` (les tests restent de la
  non-régression fonctionnelle, l'évaluation est une mesure de performance).
- Une section "Évaluation" dans l'article, clairement séparée de la
  "validation fonctionnelle" actuelle.

Ce protocole est une base de discussion pour AGRO et le relecteur, pas une
décision arrêtée.
