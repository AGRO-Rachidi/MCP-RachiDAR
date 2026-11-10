# Sévérité selon le résultat de la requête (M4.1, affiné en M5.4)

## Pourquoi

Sur la capture réelle de démonstration, le même Host usurpé obtient `200`
de la cible vulnérable (SDK 1.23.0) et `403` du témoin corrigé (SDK 1.24.0).
Jusqu'à la mission 3, les deux produisaient la même alerte, de même gravité.
Pour un analyste SOC, ce n'est pas la même chose : une porte qui s'ouvre et
une porte qui reste fermée ne demandent pas la même urgence.

Depuis M4.1, chaque alerte porte un champ `resultat`, lu dans la réponse du
MÊME flux TCP :

| Résultat | Condition |
|----------|-----------|
| `ACCEPTE` | réponse 2xx sans erreur JSON-RPC |
| `REFUS_AUTH` | réponse 401 ou 403 (le serveur exige une authentification ou une origine valide) |
| `ERREUR` | autre 4xx/5xx, ou réponse 2xx portant une erreur JSON-RPC (`"error"`) : le serveur a TRAITÉ la requête mais a échoué, sans la refuser pour authentification |
| `INCONNU` | aucune réponse observée (capture partielle, réponse perdue) |

M5.4 scinde l'ancien `REJETE` en `REFUS_AUTH` et `ERREUR`. Cela rend lisible
le cas du proxy MCP Inspector vulnérable (0.13.0) : sans jeton, il répond 404
« session absente » (il a TRAITÉ la requête sans exiger d'auth) -> `ERREUR` ;
le proxy corrigé (0.14.1) répond 401 -> `REFUS_AUTH`. La distinction est
désormais explicite, là où l'ancien `REJETE` les confondait.

Alertes de niveau serveur (`SERVEUR_NON_DECLARE`, `FREQUENCE_ANORMALE`) :
`ACCEPTE` si au moins une requête a été acceptée (le serveur sert réellement),
sinon le « moins bon » résultat observé (`ERREUR` avant `REFUS_AUTH`),
`INCONNU` sans réponse.

## Table de sévérité

| Type | ACCEPTE | REFUS_AUTH | ERREUR | INCONNU |
|------|---------|-----------|--------|---------|
| AUTH_ABSENTE | CRITIQUE | BASSE | HAUTE | HAUTE |
| INVENTAIRE_OUTILS_EXPOSE | CRITIQUE | BASSE | HAUTE | HAUTE |
| REBINDING_DNS | HAUTE | MOYENNE | MOYENNE | HAUTE |
| DESYNC_EN_TETE_CORPS | HAUTE | MOYENNE | MOYENNE | HAUTE |
| OUTIL_NON_AUTORISE | HAUTE | MOYENNE | MOYENNE | HAUTE |
| VERSION_PROTOCOLE_OBSOLETE | MOYENNE | BASSE | BASSE | MOYENNE |
| SERVEUR_NON_DECLARE | HAUTE | MOYENNE | MOYENNE | HAUTE |
| FREQUENCE_ANORMALE | MOYENNE | BASSE | BASSE | MOYENNE |

### Alertes à sévérité FIXE (non modulée par le résultat)

Deux des dix types ne dépendent pas d'une réponse serveur à une requête
précise : leur sévérité est donc fixe et ne figure pas dans la table ci-dessus.

| Type | Sévérité | Pourquoi fixe |
|------|----------|---------------|
| CONNECTIVITE_SORTANTE_NON_DECLAREE | HAUTE | fait réseau (un serveur MCP ouvre une connexion SORTANTE vers une destination hors `sorties_autorisees`) ; il n'y a pas de « résultat » d'une requête entrante à interpréter |
| HOTES_MULTIPLES | MOYENNE | observation d'inventaire (une même IP:port vue sous plusieurs identités d'hôte) ; indice d'incohérence, pas une requête acceptée ou refusée |
| MCP_EXTERNE_UTILISE (M9.2) | MOYENNE si connexion TLS (SNI) vers un nom évocateur (contient « mcp ») ou preuve de chemin (journal de proxy) sur un domaine mixte ; BASSE si DNS seul vers un nom évocateur. Un domaine MIXTE (nom générique) vu par son seul nom donne MCP_EXTERNE_INVENTAIRE, INFO, sans alerte | usage d'un service MCP public, contenu chiffré : aucun résultat de requête lisible. Gradation selon la force de la preuve, NON validée empiriquement (M13.7) |

Choix délibérés, à discuter :

- **INCONNU vaut la gravité pleine** (sauf pour les deux règles
  d'authentification, un cran en dessous) : une réponse absente de la
  capture ne doit pas faire baisser la garde.
- **`REFUS_AUTH` et `ERREUR` ne disent pas la même chose.** Pour
  l'authentification, `REFUS_AUTH` (401/403) prouve que le serveur exige
  l'auth (sain, BASSE), tandis qu'`ERREUR` (ex. 404 session) montre qu'il a
  traité SANS exiger d'auth (préoccupant, HAUTE). Pour une attaque (rebinding,
  désynchronisation), les deux signifient « tentative bloquée » (MOYENNE).
- **`isError` n'est pas un rejet.** Une réponse 2xx dont le résultat porte
  `"isError": true` (erreur au niveau de l'OUTIL, par exemple
  « Unknown tool » du SDK officiel) reste `ACCEPTE`, avec le champ
  informatif `erreur_outil`. Raison : un outil peut échouer après avoir déjà
  agi ; considérer l'échec comme un rejet minimiserait à tort.

Règles Sigma (M5.4) : AUTH_ABSENTE et INVENTAIRE se déclenchent sur `ACCEPTE`,
`ERREUR` ou `INCONNU` (tout sauf `REFUS_AUTH`, qui prouve la protection) ;
REBINDING_DNS et DESYNC_EN_TETE_CORPS sur `ACCEPTE` ou `INCONNU` seulement
(une tentative bloquée reste tracée, en sévérité abaissée).

Neo4j (M5.4) : une alerte refusée crée toujours un nœud `Alerte` (avec
`resultat` et `code_http`). Le marquage « vulnérable » n'est PAS posé si la
requête a été refusée pour auth (`REFUS_AUTH`), ni si une ATTAQUE a été
bloquée par une `ERREUR` (400/4xx). En revanche, une `ERREUR` sur AUTH_ABSENTE
(serveur qui traite sans exiger d'auth) marque bien la vulnérabilité.

## Différence entre sondes

La sonde PCAP lit le corps des réponses : elle voit une erreur JSON-RPC
renvoyée avec un code 200. Zeek, même avec le paquet, ne lit pas le corps
des réponses : il classe une telle réponse `ACCEPTE`. Aucun cas de ce type
dans le corpus (les erreurs observées viennent avec 400, 401, 403, 404 ou
421), mais l'écart est possible en production.

## Réévaluation du corpus v1 (avant / après M4.1)

Sonde PCAP, avec la politique `policy/mcp_autorises.yml`, sur les trois
captures du corpus. Commande : `python3 scripts/distribution_severites.py
--politique` (avant : code du commit 95bb2bc ; après : M4.1).

| Type | Avant M4.1 | Après M4.1 |
|------|-----------|-----------|
| AUTH_ABSENTE | CRITIQUE 17 | CRITIQUE 17 |
| DESYNC_EN_TETE_CORPS | HAUTE 2, MOYENNE 2 | HAUTE 2, MOYENNE 2 |
| FREQUENCE_ANORMALE | MOYENNE 4 | MOYENNE 4 |
| INVENTAIRE_OUTILS_EXPOSE | CRITIQUE 5 | CRITIQUE 5 |
| OUTIL_NON_AUTORISE | HAUTE 1 | HAUTE 1 |
| REBINDING_DNS | HAUTE 5 | HAUTE 2, MOYENNE 3 |
| SERVEUR_NON_DECLARE | HAUTE 3 | HAUTE 3 |
| VERSION_PROTOCOLE_OBSOLETE | MOYENNE 24 | MOYENNE 21, BASSE 3 |
| **Total** | CRITIQUE 22, HAUTE 11, MOYENNE 30, BASSE 0 | CRITIQUE 22, HAUTE 8, MOYENNE 30, BASSE 3 |

Lecture :

- Les **types** d'alerte et leur nombre sont inchangés (63 alertes) : la
  conformité flux par flux reste 40/40 pour la sonde PCAP. Seule la
  gravité change.
- **3 REBINDING_DNS passent de HAUTE à MOYENNE** : les tentatives bloquées
  par le témoin corrigé (403) et par le SDK officiel (421). Les 2 tentatives
  acceptées restent HAUTE.
- **3 VERSION_PROTOCOLE_OBSOLETE passent à BASSE** : requêtes d'une version
  ancienne refusées (403, 404, 421).
- Les 2 DESYNC rejetées par le SDK officiel étaient déjà MOYENNE (règle de
  la mission 3, désormais générale).
- **Le chemin AUTH_ABSENTE + REJETE = BASSE est éprouvé sur trafic réel**
  depuis la v1.1 du corpus (capture Inspector) : MCP Inspector 0.14.1
  (corrigé) répond 401 à une requête MCP sans jeton, et 0.13.0 (vulnérable)
  404 faute de session. Les deux donnent REJETE, donc BASSE. LIMITE assumée :
  le champ `resultat` binaire (2xx contre non-2xx) ne distingue pas un 404
  « session absente » (le serveur a traité sans exiger d'auth, la CVE réelle)
  d'un 401 « auth exigée ». Le contraste de CVE-2025-49596 vit donc dans le
  CODE HTTP, porté par l'alerte (champ `code_http`), pas dans `resultat`.

Détail par capture, après M4.1 :

| Capture | Type | Résultat | Sévérité | Nombre |
|---------|------|----------|----------|--------|
| heritee-sans-etat | AUTH_ABSENTE | ACCEPTE | CRITIQUE | 8 |
| heritee-sans-etat | FREQUENCE_ANORMALE | ACCEPTE | MOYENNE | 2 |
| heritee-sans-etat | INVENTAIRE_OUTILS_EXPOSE | ACCEPTE | CRITIQUE | 2 |
| heritee-sans-etat | REBINDING_DNS | ACCEPTE | HAUTE | 1 |
| heritee-sans-etat | REBINDING_DNS | REJETE | MOYENNE | 2 |
| heritee-sans-etat | SERVEUR_NON_DECLARE | ACCEPTE | HAUTE | 1 |
| heritee-sans-etat | VERSION_PROTOCOLE_OBSOLETE | ACCEPTE | MOYENNE | 14 |
| heritee-sans-etat | VERSION_PROTOCOLE_OBSOLETE | REJETE | BASSE | 2 |
| heritee-session-pinot | AUTH_ABSENTE | ACCEPTE | CRITIQUE | 5 |
| heritee-session-pinot | INVENTAIRE_OUTILS_EXPOSE | ACCEPTE | CRITIQUE | 1 |
| heritee-session-pinot | SERVEUR_NON_DECLARE | ACCEPTE | HAUTE | 1 |
| heritee-session-pinot | VERSION_PROTOCOLE_OBSOLETE | ACCEPTE | MOYENNE | 6 |
| moderne-2026-07-28 | AUTH_ABSENTE | ACCEPTE | CRITIQUE | 4 |
| moderne-2026-07-28 | DESYNC_EN_TETE_CORPS | ACCEPTE | HAUTE | 2 |
| moderne-2026-07-28 | DESYNC_EN_TETE_CORPS | REJETE | MOYENNE | 2 |
| moderne-2026-07-28 | FREQUENCE_ANORMALE | ACCEPTE | MOYENNE | 2 |
| moderne-2026-07-28 | INVENTAIRE_OUTILS_EXPOSE | ACCEPTE | CRITIQUE | 2 |
| moderne-2026-07-28 | OUTIL_NON_AUTORISE | ACCEPTE | HAUTE | 1 |
| moderne-2026-07-28 | REBINDING_DNS | ACCEPTE | HAUTE | 1 |
| moderne-2026-07-28 | REBINDING_DNS | REJETE | MOYENNE | 1 |
| moderne-2026-07-28 | SERVEUR_NON_DECLARE | ACCEPTE | HAUTE | 1 |
| moderne-2026-07-28 | VERSION_PROTOCOLE_OBSOLETE | ACCEPTE | MOYENNE | 1 |
| moderne-2026-07-28 | VERSION_PROTOCOLE_OBSOLETE | REJETE | BASSE | 1 |
