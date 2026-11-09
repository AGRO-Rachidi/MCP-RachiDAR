| Serveur | Trafic | Vie prévue (s) | Vie réelle joignable (s) | Requêtes 200 | Passif : plan / recalc. / observé | Actif : plan / recalc. / observé | Alertes client / scanner |
|---|---|---|---|---|---|---|---|
| eph1 | fantome | 332-335 | jamais joignable (lance a 336, ecoute a None, fin 336.098) | 0/0 | non / non / non | non / non / non | 0 / 0 |
| eph2 | fantome | 352-386 | 355-386 | 0/0 | non / non / non | oui / oui / oui | 0 / 3 |
| eph3 | fantome | 5-12 | 9-12 | 0/0 | non / non / non | non / non / non | 0 / 0 |
| eph4 | fantome | 211-301 | 215-301 | 0/0 | non / non / non | oui / oui / oui | 0 / 3 |
| eph5 | oui | 345-498 | 348-498 | 4/5 | oui / oui / oui | oui / oui / oui | 8 / 6 |
| eph6 | oui | 319-340 | 325-340 | 0/1 | oui / non / non | non / non / non | 0 / 0 |
| eph7 | oui | 72-103 | 79-103 | 2/3 | oui / oui / oui | oui / oui / oui | 4 / 3 |
| eph8 | oui | 396-458 | 400-458 | 2/2 | oui / oui / oui | oui / oui / oui | 4 / 3 |

Passif : plan 4/8, recalcule 3/8, observe 3/8 ; accord plan/observe 7/8
Actif  : plan 5/8, recalcule 5/8, observe 5/8 ; accord plan/observe 8/8
Hybride : plan 6/8, recalcule 5/8, observe 5/8 ; accord plan/observe 7/8
Hybride par serveur (observe) : eph1 non, eph2 oui, eph3 non, eph4 oui, eph5 oui, eph6 non, eph7 oui, eph8 oui
Fantomes vus : passif 0/4, actif 2/4, hybride 2/4
Delai naissance prevue -> serveur a l'ecoute (s) : {'eph2': 3.6, 'eph3': 3.7, 'eph4': 3.9, 'eph5': 3.4, 'eph6': 5.5, 'eph7': 7.1, 'eph8': 3.8}
Alertes dues au scanner (exclues du passif) : 18
