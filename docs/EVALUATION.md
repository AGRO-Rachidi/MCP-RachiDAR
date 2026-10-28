# Évaluation sur trafic tiers (M4.4)

Ce document est séparé de la VALIDATION FONCTIONNELLE (docs du corpus,
tests/) : il mesure le comportement de MCP-SENTINEL sur du trafic que NOUS
n'avons pas produit, pour estimer les faux positifs en conditions moins
favorables.

## Source et vérité terrain

- Capture : Stratosphere Lab, Malware Capture Facility Project (CVUT Prague),
  jeu CTU-Normal-32 (`2017-05-02_normal.pcap`) : navigation HTTPS normale vers
  des sites populaires, PCAP complet avec contenu.
  https://mcfp.felk.cvut.cz/publicDatasets/CTU-Normal-32/
- Licence/citation (README de la capture) : « Garcia, Sebastian. Malware
  Capture Facility Project. Retrieved from https://stratosphereips.org ». La
  capture n'est PAS redistribuée dans ce dépôt ; seuls le script de
  téléchargement (`scripts/telecharger_trafic_negatif.sh`, avec empreinte
  SHA-256) et les résultats le sont. Données dans `donnees_tierces/`
  (ignoré par Git).
- Vérité terrain : capture du 2017-05-02, soit AVANT la
  création de MCP (novembre 2024). Elle ne contient donc AUCUN serveur MCP :
  toute alerte MCP y est un faux positif.
- Pourquoi pas CIC-IDS2017 (exemple de la consigne) : son téléchargement
  officiel exige un formulaire nominatif (à remplir par AGRO) ; CTU-Normal est
  téléchargeable directement et convient à la même fin (trafic bénin tiers
  antérieur à MCP).

## Protocole

1. Faux positifs bruts : analyse de la capture par la sonde PCAP et par Zeek ;
   comptage des alertes MCP par type (toutes sont des faux positifs).
2. Expérience de bruit : insertion des flux MCP réels du corpus DANS ce
   trafic de fond (concaténation en flux, octets inchangés), puis nouvelle
   analyse ; on vérifie que les vrais positifs du corpus restent détectés et
   qu'aucune classe parasite n'apparaît.
Commande : `python3 scripts/evaluer_trafic_negatif.py <capture>`.

## Garde-fou reproductible (sans la capture tierce)

Indépendamment de la capture tierce (volumineuse, non versionnée), un test de
non-régression `tests/test_faux_positifs_negatif.py` vérifie en CI, sur un
petit trafic HTTP FORGÉ et non-MCP (page web, API JSON classique, JSON-RPC
dont la méthode n'est pas MCP), que la sonde ne détecte aucun serveur MCP et
ne lève aucune alerte. Ce garde-fou ne remplace pas la mesure sur trafic réel
ci-dessous : il la complète.

## Résultats (2026-10-28)

Mesure réalisée sur un ÉCHANTILLON de la capture tierce : les 133 599 230
premiers octets (276 420 paquets), faute d'avoir pu télécharger les 862 Mo
complets sur ce réseau lent et instable. Échantillon nettoyé au dernier
paquet complet (scripts/fusionner_pcap.py). SHA-256 de l'échantillon :
`96af3210bab284f3ae413de237a66cd534b512ef50b20b4f92f5eb1734da0370`. Le téléchargement du jeu complet est relancé ; la mesure de RÉFÉRENCE
sur les 862 Mo sera ajoutée ensuite. Cet échantillon reste du trafic tiers
réel, antérieur à MCP : la vérité terrain (zéro serveur MCP) est inchangée.

Commande : `python3 scripts/evaluer_trafic_negatif.py <échantillon>`.

### Expérience 1 : trafic tiers seul (aucun serveur MCP attendu)

- Serveurs MCP détectés : **0** (attendu 0).
- Faux positifs par type : **aucun**.
- Faux positifs totaux : **0** sur 276 420 paquets.

Lecture : sur de la navigation HTTPS réelle, la sonde ne lève aucune alerte
MCP. La plupart du trafic est chiffré (TLS) et ne contient pas de HTTP clair ;
la sonde l'écarte sans bruit. Résultat cohérent avec le garde-fou unitaire
(trafic non-MCP forgé) de tests/test_faux_positifs_negatif.py.

### Expérience 2 : flux MCP du corpus noyés dans ce fond tiers

Les 4 captures du corpus (flux MCP réels) sont concaténées dans le trafic de
fond (276 984 paquets au total), puis le tout est réanalysé.

- Serveurs MCP détectés : **7** (les 7 serveurs MCP du corpus ; fake-pinot
  n'est pas un serveur MCP).
- Alertes par type : AUTH_ABSENTE 23, INVENTAIRE_OUTILS_EXPOSE 7,
  REBINDING_DNS 6, DESYNC_EN_TETE_CORPS 4, HOTES_MULTIPLES 4.
- Ces nombres sont EXACTEMENT ceux du corpus analysé seul : le trafic de fond
  n'ajoute aucune alerte (aucune classe parasite) et n'en masque aucune
  (aucune classe attendue manquante).

Lecture : la détection des vrais positifs reste identique quand les flux MCP
sont dilués dans du trafic réel. La sonde ne se laisse ni tromper ni noyer.

## Limites de cette évaluation

- Échantillon (133 Mo) et non la journée complète : mesure INDICATIVE. La
  mesure de référence sur les 862 Mo reste à produire (téléchargement en
  cours). À refaire avant toute affirmation chiffrée dans l'article.
- Capture très majoritairement chiffrée (HTTPS) : elle éprouve surtout
  l'absence de faux positifs, peu la détection en clair (déjà couverte par le
  corpus). Une capture tierce contenant du HTTP MCP en clair n'existe pas
  publiquement à notre connaissance.
- Une seule source tierce : CTU-Normal-32. D'autres sources renforceraient la
  mesure.
