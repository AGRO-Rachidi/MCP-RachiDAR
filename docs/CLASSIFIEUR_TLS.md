# Classifier le trafic chiffré par sa forme : piste évaluée (M9.4)

Script `scripts/classifieur_tls.py`, données `scripts/banc_sessions_tls.sh` et
`scripts/generer_sessions_mcp.py`, résultats bruts `docs/classifieur_m9_4/`.

Statut : PISTE EXPÉRIMENTALE. Au mieux un indice de PRIORISATION pour la sonde
active (M9.1), JAMAIS une détection. Les chiffres ci-dessous sont publiés tels
quels.

## Question

Sans déchiffrement, peut-on reconnaître un flux TLS qui transporte du MCP à sa
seule FORME (durée, octets, paquets, rapports), lue dans le `conn.log` de Zeek ?

## Protocole (fixé avant le premier résultat)

- **Positifs** : sessions MCP GÉNÉRÉES PAR NOUS avec le vrai client officiel (SDK
  Python `mcp` 2.3.0) à travers le proxy nginx du labo ; seul le segment chiffré
  est capturé. Trois profils tirés au hasard (court, interactif, long).
- **Négatifs** : flux TLS de trafic tiers ANTÉRIEUR à MCP (captures CTU de 2017).
- **Séparation** : apprentissage = graine 1 + CTU-Normal-32 ; test = graine 2 +
  CTU-Normal-23 (autre jour, autres machines).
- **Variables** : forme seulement. Ni adresse, ni port, ni version TLS.
- **Modèle** : arbre de décision de profondeur 3, classes rééquilibrées.
- **Référence** : l'heuristique « flux ≥ 30 s » qui propose des candidats à la
  sonde active.

**Contrôle ajouté APRÈS le premier résultat** (et signalé comme tel) : l'outil
`echo` du générateur renvoie exactement la requête reçue. Un troisième jeu de
test (graine 3) appelle un autre outil (`lire_capteur`, réponse courte et
indépendante), sans réapprendre l'arbre.

## Résultats (2026-11-09)

| Jeu | Positifs | Négatifs | Précision | Rappel | Fausses alertes par heure de trafic tiers |
|---|---|---|---|---|---|
| apprentissage (CTU-32, 3,95 h) | 82 | 10 246 | 0,271 | 1,000 | 55,9 |
| test (CTU-23, 2,19 h) | 73 | 3 076 | 0,900 | 0,986 | 3,7 |
| **test, autre outil** | 78 | 3 076 | 0,864 | **0,654** | 3,7 |
| référence « flux ≥ 30 s », test | 73 | 3 076 | 0,002 | 0,027 | 554,8 |

Matrices de confusion complètes : `docs/classifieur_m9_4/resultats_classifieur.md`.

Règle apprise, presque à elle seule : « octets par paquet émis par le client
> 198 ET octets du serveur entre 1 et 1,6 fois ceux du client ».

## Lecture

1. **Le biais du générateur est démontré** : la règle exploite la SYMÉTRIE de
   l'écho. Avec un autre outil, le rappel tombe de 0,986 à 0,654 à arbre
   inchangé. Le 0,90 / 0,986 du premier test mesure en partie notre générateur.
2. **La précision dépend de la capture tierce** : 221 faux positifs en 4 heures
   sur CTU-32 (56 par heure), 8 en 2 heures sur CTU-23. Rapporté à un réseau
   d'entreprise, c'est trop pour une alerte, peut-être acceptable pour classer
   des candidats à une sonde active (qui coûte 1 à 6 requêtes par candidat).
3. **L'heuristique « flux ≥ 30 s » est inutilisable** comme déclencheur : elle
   rate presque tous les flux MCP (sessions courtes du labo) et retient des
   centaines de flux tiers par heure (connexions HTTPS gardées ouvertes). À
   retirer ou à déclasser dans la sonde active.

## Menaces à la validité

- Positifs et négatifs viennent de MONDES différents : labo (latence quasi
  nulle, TLS 1.3, un seul serveur, un seul client) contre réseaux de 2017.
  Le classifieur peut apprendre « labo contre Internet de 2017 » plutôt que
  « MCP contre le reste ».
- Un seul serveur MCP (deux outils), un seul SDK client, un seul proxy.
- Aucun trafic MCP tiers réel : la collecte consentie
  (docs/PROTOCOLE_TRAFIC_CONSENTI.md) est le seul moyen de lever ce biais.

## Conclusion

Piste NON concluante en l'état. Elle n'entre pas dans les sondes de
MCP-SENTINEL. Elle reste écrite pour l'article comme résultat négatif honnête,
avec le contrôle qui a révélé le biais.
