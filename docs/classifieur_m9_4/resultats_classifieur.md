## Données

| Jeu | Flux MCP chiffrés (labo, générés par nous) | Flux TLS tiers (CTU) | Durée de la capture tierce |
|---|---|---|---|
| apprentissage | 82 (graine 1, echo) | 10246 (CTU-Normal-32) | 3.95 h |
| test | 73 (graine 2, echo) | 3076 (CTU-Normal-23) | 2.19 h |
| test, autre outil | 78 (graine 3, lire_capteur) | 3076 (CTU-Normal-23) | 2.19 h |

## Règles apprises (arbre de profondeur 3)

```
|--- octets_par_paquet_client <= 198.3
|   |--- octets_par_paquet_client <= 0.2
|   |   |--- class: 0.0
|   |--- octets_par_paquet_client >  0.2
|   |   |--- class: 0.0
|--- octets_par_paquet_client >  198.3
|   |--- rapport_serveur_client <= 1.0
|   |   |--- class: 0.0
|   |--- rapport_serveur_client >  1.0
|   |   |--- rapport_serveur_client <= 1.6
|   |   |   |--- class: 1.0
|   |   |--- rapport_serveur_client >  1.6
|   |   |   |--- class: 0.0
```

## Résultats

| Méthode, jeu | Précision | Rappel | VP | FN | FP | VN | Fausses alertes par heure de trafic tiers |
|---|---|---|---|---|---|---|---|
| arbre, apprentissage | 0.271 | 1.000 | 82 | 0 | 221 | 10025 | 55.9 |
| référence « flux >= 30 s », apprentissage | 0.000 | 0.000 | 0 | 82 | 4244 | 6002 | 1074.0 |
| arbre, test | 0.900 | 0.986 | 72 | 1 | 8 | 3068 | 3.7 |
| référence « flux >= 30 s », test | 0.002 | 0.027 | 2 | 71 | 1216 | 1860 | 554.8 |
| arbre, test, autre outil | 0.864 | 0.654 | 51 | 27 | 8 | 3068 | 3.7 |
| référence « flux >= 30 s », test, autre outil | 0.000 | 0.000 | 0 | 78 | 1216 | 1860 | 554.8 |

Importance des variables (arbre) : octets_par_paquet_client 0.89, rapport_serveur_client 0.11.
