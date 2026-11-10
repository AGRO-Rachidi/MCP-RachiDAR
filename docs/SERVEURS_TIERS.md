# Serveurs MCP écrits par d'autres, pris dans le registre (M9.6)

Banc `scripts/banc_serveurs_tiers.py`, analyse `scripts/analyser_serveurs_tiers.py`,
preuves `docs/serveurs_tiers_m9_6/`. Objection 5 (généralisation à des
implémentations inconnues).

## Protocole (fixé AVANT les essais)

- **Sélection** dans l'instantané du registre officiel du 2026-11-09 : paquet npm
  ou PyPI déclarant un transport `streamable-http` à URL LOCALE, aucune variable
  d'environnement obligatoire, dépôt public, licence approuvée par l'OSI vérifiée
  à la source (API GitHub). 211 candidats.
- **Classement** : téléchargements du dernier mois (API npm, pypistats), un
  serveur par auteur. On essaie dans l'ordre, on note CHAQUE échec avec sa cause,
  jusqu'à 10 serveurs qui fonctionnent.
- **Lancement** : uniquement avec les arguments que l'auteur a DÉCLARÉS dans le
  registre (sans lire sa documentation), plus quelques variables génériques sans
  secret. Installation dans un conteneur jetable (`npm install --ignore-scripts` :
  aucun script d'installation tiers exécuté) ; exécution sur un réseau Docker
  INTERNE, sans aucune sortie, sans capacités, sans élévation de privilèges,
  mémoire bornée.
- **Pilotage** : le vrai client officiel (SDK Python `mcp` 2.3.0, mode auto), dans
  l'espace réseau du serveur (comme sur un poste) ; liste des outils SEULEMENT,
  jamais d'appel d'outil. Trafic capturé. Sonde active depuis le réseau interne.
- **Réussite** (définition révisée après le premier serveur protégé) : le serveur
  a ÉCOUTÉ et répondu en HTTP aux requêtes MCP du client officiel, même par un
  refus (401).

## Résultat de la sélection : 39 essais, 10 serveurs, 29 échecs

| Cause de l'échec | Nombre | Essais |
|---|---|---|
| licence non déclarée (NOASSERTION) | 3 | s16, s17, s31 |
| version déclarée absente de PyPI | 3 | s06, s13, s34 |
| paquet sans exécutable (bibliothèque, greffon) | 3 | s01, s04, s27 |
| démarre en stdio malgré le transport HTTP déclaré | 3 | s09, s15, s30 |
| arguments déclarés inadaptés (aide affichée, sous-commande manquante, argument refusé) | 7 | s02, s07, s10, s11, s19, s22, s33 |
| configuration ou identifiants requis au démarrage | 5 | s05, s18, s24, s26, s36 |
| téléchargement au démarrage impossible (réseau interne) | 2 | s08, s28 |
| plateforme (outil pour Windows) | 1 | s12 |
| aucune écoute dans le délai de 45 s, sans message clair | 2 | s23, s37 |

**Constat sur le registre** : sur 36 candidats à la licence vérifiée, 26 ne
démarrent PAS en serveur HTTP avec les seules indications de leur entrée de
registre. Les métadonnées du registre ne suffisent pas à exécuter un serveur ; un
inventaire automatique fondé sur elles serait trompeur. Un essai (s14) a d'abord
échoué par un défaut de NOTRE lanceur (« port » trouvé dans « --transport ») :
écarté et refait (`essais_invalides.jsonl`).

## Les 10 serveurs (scores A et B)

| # | Paquet | Téléch./mois | Licence | Écoute | Client officiel | PCAP | Zeek | Sonde active A | Sonde active B |
|---|---|---|---|---|---|---|---|---|---|
| s03 | `@aventurevc/mcp-server` 0.8.408 | 58 062 | Apache-2.0 | boucle locale | refusé (401 Bearer) | reconnu | reconnu | INJOIGNABLE | INJOIGNABLE |
| s14 | `cloakbrowser-mcp` 1.15.1 | 2 148 | MIT | boucle locale | échec (400 puis 500) | reconnu | reconnu | INJOIGNABLE | INJOIGNABLE |
| s20 | `aem-mcp-server` 1.3.9 | 1 131 | AGPL-3.0 | toutes interfaces | 35 outils | reconnu, 35/35 | reconnu | **NON_MCP** | MCP_CONFIRME |
| s21 | `rn-devtools-hub` 0.22.0 | 1 117 | MIT | toutes interfaces | 69 outils | reconnu, 69/69 | reconnu | **NON_MCP** | INDETERMINE (403) |
| s25 | `ssh-mcp-pro` 1.4.0 | 782 | MIT | boucle locale | 46 outils | reconnu, 46/46 | reconnu | INJOIGNABLE | INJOIGNABLE |
| s29 | `@apireno/domshell` 2.0.10 | 660 | MIT | boucle locale | 2 outils | reconnu, 2/2 | reconnu | INJOIGNABLE | INJOIGNABLE |
| s32 | `@sena-labs/oz-mcp-server` 2.0.0 | 484 | MIT | boucle locale | 6 outils | reconnu, 6/6 | reconnu | INJOIGNABLE | INJOIGNABLE |
| s35 | `@miller-joe/comfyui-mcp` 0.2.1 | 394 | MIT | toutes interfaces | 8 outils | reconnu, 8/8 | reconnu | MCP_CONFIRME | MCP_CONFIRME |
| s38 | `placeroot` 0.12.0 | 341 | MIT | boucle locale | 48 outils | reconnu, 48/48 | reconnu | INJOIGNABLE | INJOIGNABLE |
| s39 | `japan-seasons-mcp` 0.5.0 | 336 | MIT | toutes interfaces | 17 outils | reconnu, 17/17 | reconnu | MCP_CONFIRME | MCP_CONFIRME |

- **Sondes passives** : 10 serveurs sur 10 reconnus par PCAP et par Zeek ;
  inventaire des outils COMPLET sur le fil pour les 8 qui en ont servi.
- **Sonde active** : 6 serveurs n'écoutent que sur la boucle locale :
  `INJOIGNABLE` depuis le réseau est la bonne réponse (seul l'agent de poste les
  verrait, M9.3). Sur les 4 qui écoutent sur toutes les interfaces, score A : 2
  faux « non MCP » ; score B : 0 (s21 refuse les clients du réseau par un 403
  sans explication : `INDETERMINE` est la réponse honnête).
- **Exposition** : 4 serveurs sur 10 écoutent sur TOUTES les interfaces ; 3
  d'entre eux (s20, s35, s39) servent sans authentification n'importe quel poste
  du réseau (confirmé par la sonde active) ; s21 refuse les clients du réseau
  (403). 1 serveur sur 10 exige un jeton (s03).

## Défauts trouvés dans NOS outils (et corrigés)

1. **Sonde active** : elle concluait NON_MCP dès le premier chemin déclaré (« / »)
   sans essayer « /mcp ». Score A 2 faux négatifs, score B 0 ; 2 tests.
2. **Sonde PCAP** (code gelé) : résultat attribué par FLUX TCP. Avec le
   keep-alive d'un vrai client, une seule réponse en erreur (405 au GET du flux
   SSE) faisait classer en ERREUR un `tools/list` réussi (s20). Corrigé :
   appariement par rang de la requête dans le flux. Jeux publiés inchangés
   (corpus 48/48) ; seul le trafic keep-alive change.
3. **Script d'analyse** : chemin relatif passé à `docker run -v` (refusé), erreur
   avalée : Zeek n'avait jamais tourné. Corrigé ; un échec d'outil est désormais
   une erreur, jamais un résultat négatif.

## Ce que donnent les constats (M9.7) sur ces serveurs

Trafic du client officiel seulement (celui de notre sonde est écarté), sonde PCAP
corrigée : 38 événements bruts deviennent 9 constats. Le serveur protégé s03 ne
produit AUCUNE alerte (inventaire « serveur protégé ») ; les 9 autres ont un
constat « accès sans authentification » (HAUTE pour les 8 qui servent
`tools/list` sans jeton, BASSE pour s14 dont la couche MCP répond en erreur sans
exiger de jeton). Avec l'ancienne attribution par flux, s20 n'avait qu'un constat
BASSE (`docs/serveurs_tiers_m9_6/constats_scoreA_par_flux.md`).

## Limites

- Lancement fondé sur le registre seul : les serveurs qui exigent de lire leur
  documentation sont absents de l'échantillon (biais vers les serveurs simples).
- Un seul client (SDK Python), aucun appel d'outil, trafic GÉNÉRÉ PAR NOUS contre
  des serveurs écrits par d'autres (pas de trafic tiers réel).
- 10 serveurs, une exécution chacun ; les causes d'échec sont lues dans les
  journaux de démarrage, sans enquête plus poussée.
