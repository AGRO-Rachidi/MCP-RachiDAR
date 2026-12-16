# Sévérité selon le résultat de la requête (M4.1, affiné en M5.4, refondu en M9.7)

> **Depuis M9.7, l'analyste ne reçoit plus les événements bruts mais des CONSTATS**
> (section « M9.7 : des alertes aux constats », en fin de document). Les
> sections qui suivent décrivent la couche des ÉVÉNEMENTS BRUTS : elle est
> conservée telle quelle (journal, preuves) et sert de score A.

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

## Table de sévérité des événements bruts (score A de M9.7)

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


## M9.7 : des alertes aux constats

### Le problème (score A, comportement publié jusqu'à M9.6)

Chaque événement brut était présenté comme une alerte. AUTH_ABSENTE partait
pour TOUTE requête MCP sans jeton, quel que soit le résultat :

| Résultat | AUTH_ABSENTE levée ? | Sévérité (score A) | Nombre mesuré (corpus, clients réels, test à l'aveugle) |
|---|---|---|---|
| ACCEPTE | oui | CRITIQUE | 33 |
| REFUS_AUTH (401/403) | oui | BASSE | 3 (Inspector 0.14.1 corrigé) |
| ERREUR | oui | HAUTE | 8 (400 : 5 ; 404 : 3 sur l'Inspector 0.13.0 vulnérable) |
| INCONNU | oui | HAUTE | 0 |

INVENTAIRE_OUTILS_EXPOSE suivait la même table (ACCEPTE 9, ERREUR 2,
REFUS_AUTH 1). Mesure : `scripts/compter_alertes.py`,
`mesures/m9.7/alertes_scoreA.md` (non versionné, régénérable). Conséquence :
un client officiel qui suit le parcours OAuth (premier essai sans jeton, 401,
puis jeton) produisait une alerte sur un serveur PARFAITEMENT protégé (mesuré :
1 alerte, scénario `scripts/demo_oauth.sh`, preuves `docs/oauth_m9_7/`), et un
même serveur ouvert produisait une alerte par requête (au plus 8 lignes pour
un seul problème dans le corpus : VERSION_OBSOLETE_ACCEPTEE sur
172.20.10.21:6300, capture heritee-sans-etat).

### Le principe (consigne du superviseur, appliqué à TOUS les types)

1. **Faiblesse confirmée du serveur** : constat GRAVE, rattaché au SERVEUR.
2. **Intention malveillante évidente, même refusée** : alerte MODÉRÉE, rattachée
   au poste CLIENT ; le serveur est noté sain.
3. **Comportement normal du protocole** : aucune alerte (au plus une entrée
   d'inventaire, INFO, jamais présentée comme alerte).

Les événements bruts sont CONSERVÉS (journal, preuves, score A) ; la couche
`analyzer/constats.py` les regroupe : **un constat par (serveur, problème)**,
une alerte client par (poste, problème), avec leurs preuves rattachées (outils
listés et appelés, par leur seul nom, jamais leurs arguments ; appelants ;
première et dernière observation ; échantillon de 20 événements).

### Lire la réponse du serveur

| Code observé | Ce qu'il prouve | Pourquoi |
|---|---|---|
| 2xx sans erreur | la requête a abouti | |
| 2xx avec erreur JSON-RPC | la couche MCP a TRAITÉ la requête | aucune barrière ne l'a arrêtée avant |
| 401 | refus d'authentification | barrière en place |
| 403 | refus d'authentification, SAUF sur une requête qui est aussi une tentative de rebinding : là, refus du Host (9B.4) | les SDK TypeScript officiels v1 et v2 refusent un Host inconnu par 403 AVANT le jeton, même sur un serveur OUVERT (mesuré) |
| 421 | Host refusé | protège du rebinding, ne dit RIEN de l'authentification |
| 400, 422 | sur une requête MCP LISIBLE : refus du CONTENU, donc APRÈS les barrières d'authentification et de Host | vérifié (9B.4) : SDK Python 2.3.0, SDK TypeScript v1 1.32.2 et v2 2.4.0, serveur tiers protégé s03 ; un JSON ILLISIBLE reçoit 400 avant le jeton en TypeScript, mais ne produit aucun événement (rien de lisible). Sévérité BASSE maintenue (preuve plus faible qu'un succès) |
| 404, 405, 5xx | non conclusif | un 404 peut être « chemin inconnu » comme « session absente » |
| pas de réponse | non conclusif | capture partielle |

### Tableau de classement (score B, généré depuis le code)

Généré par `scripts/tableau_principe.py` à partir de `constats.classer`, sans
recopie à la main.

| Événement brut | succès 2xx | 401/403 | 421 Host refusé | 400 contenu refusé | 404/405/5xx | erreur JSON-RPC en 2xx | réponse non vue |
|---|---|---|---|---|---|---|---|
| AUTH_ABSENTE | **constat SERVEUR** ACCES_SANS_AUTH (selon preuve) | inventaire SERVEUR_PROTEGE (INFO) | inventaire AUTH_NON_CONCLUSIVE (INFO) | **constat SERVEUR** ACCES_SANS_AUTH (BASSE) | inventaire AUTH_NON_CONCLUSIVE (INFO) | **constat SERVEUR** ACCES_SANS_AUTH (BASSE) | inventaire AUTH_NON_CONCLUSIVE (INFO) |
| INVENTAIRE_OUTILS_EXPOSE | **constat SERVEUR** ACCES_SANS_AUTH (selon preuve) | inventaire SERVEUR_PROTEGE (INFO) | inventaire AUTH_NON_CONCLUSIVE (INFO) | **constat SERVEUR** ACCES_SANS_AUTH (BASSE) | inventaire AUTH_NON_CONCLUSIVE (INFO) | **constat SERVEUR** ACCES_SANS_AUTH (BASSE) | inventaire AUTH_NON_CONCLUSIVE (INFO) |
| REBINDING_DNS | **constat SERVEUR** REBINDING_CONFIRME (HAUTE) | **alerte CLIENT** TENTATIVE_REBINDING (MOYENNE) | **alerte CLIENT** TENTATIVE_REBINDING (MOYENNE) | **constat SERVEUR** REBINDING_CONFIRME (MOYENNE) | **alerte CLIENT** TENTATIVE_REBINDING (MOYENNE) | **constat SERVEUR** REBINDING_CONFIRME (HAUTE) | **alerte CLIENT** TENTATIVE_REBINDING (MOYENNE) |
| DESYNC_EN_TETE_CORPS | **constat SERVEUR** DESYNC_ACCEPTEE (HAUTE) | **alerte CLIENT** TENTATIVE_DESYNC (MOYENNE) | **alerte CLIENT** TENTATIVE_DESYNC (MOYENNE) | **alerte CLIENT** TENTATIVE_DESYNC (MOYENNE) | **alerte CLIENT** TENTATIVE_DESYNC (MOYENNE) | **constat SERVEUR** DESYNC_ACCEPTEE (HAUTE) | **alerte CLIENT** TENTATIVE_DESYNC (MOYENNE) |
| OUTIL_NON_AUTORISE | **constat SERVEUR** OUTIL_INTERDIT_EXECUTE (HAUTE) | **alerte CLIENT** TENTATIVE_OUTIL_INTERDIT (BASSE) | **alerte CLIENT** TENTATIVE_OUTIL_INTERDIT (BASSE) | **alerte CLIENT** TENTATIVE_OUTIL_INTERDIT (BASSE) | **alerte CLIENT** TENTATIVE_OUTIL_INTERDIT (BASSE) | **alerte CLIENT** TENTATIVE_OUTIL_INTERDIT (BASSE) | **alerte CLIENT** TENTATIVE_OUTIL_INTERDIT (BASSE) |
| SERVEUR_NON_DECLARE | **constat SERVEUR** SERVEUR_NON_DECLARE (HAUTE) | **constat SERVEUR** SERVEUR_NON_DECLARE (MOYENNE) | **constat SERVEUR** SERVEUR_NON_DECLARE (MOYENNE) | **constat SERVEUR** SERVEUR_NON_DECLARE (MOYENNE) | **constat SERVEUR** SERVEUR_NON_DECLARE (MOYENNE) | **constat SERVEUR** SERVEUR_NON_DECLARE (MOYENNE) | **constat SERVEUR** SERVEUR_NON_DECLARE (MOYENNE) |
| VERSION_PROTOCOLE_OBSOLETE | **constat SERVEUR** VERSION_OBSOLETE_ACCEPTEE (MOYENNE) | inventaire VERSION_OBSOLETE_REFUSEE (INFO) | inventaire VERSION_OBSOLETE_REFUSEE (INFO) | inventaire VERSION_OBSOLETE_REFUSEE (INFO) | inventaire VERSION_OBSOLETE_REFUSEE (INFO) | inventaire VERSION_OBSOLETE_REFUSEE (INFO) | inventaire VERSION_OBSOLETE_REFUSEE (INFO) |
| FREQUENCE_ANORMALE | **alerte CLIENT** FREQUENCE_ANORMALE (MOYENNE) | **alerte CLIENT** FREQUENCE_ANORMALE (MOYENNE) | **alerte CLIENT** FREQUENCE_ANORMALE (MOYENNE) | **alerte CLIENT** FREQUENCE_ANORMALE (MOYENNE) | **alerte CLIENT** FREQUENCE_ANORMALE (MOYENNE) | **alerte CLIENT** FREQUENCE_ANORMALE (MOYENNE) | **alerte CLIENT** FREQUENCE_ANORMALE (MOYENNE) |
| HOTES_MULTIPLES | inventaire IDENTITES_HOTE_MULTIPLES (INFO) | inventaire IDENTITES_HOTE_MULTIPLES (INFO) | inventaire IDENTITES_HOTE_MULTIPLES (INFO) | inventaire IDENTITES_HOTE_MULTIPLES (INFO) | inventaire IDENTITES_HOTE_MULTIPLES (INFO) | inventaire IDENTITES_HOTE_MULTIPLES (INFO) | inventaire IDENTITES_HOTE_MULTIPLES (INFO) |
| CONNECTIVITE_SORTANTE_NON_DECLAREE | **constat SERVEUR** SORTIE_NON_DECLAREE (HAUTE) | **constat SERVEUR** SORTIE_NON_DECLAREE (HAUTE) | **constat SERVEUR** SORTIE_NON_DECLAREE (HAUTE) | **constat SERVEUR** SORTIE_NON_DECLAREE (HAUTE) | **constat SERVEUR** SORTIE_NON_DECLAREE (HAUTE) | **constat SERVEUR** SORTIE_NON_DECLAREE (HAUTE) | **constat SERVEUR** SORTIE_NON_DECLAREE (HAUTE) |
| MCP_EXTERNE_UTILISE | **alerte CLIENT** USAGE_MCP_EXTERNE (BASSE) | **alerte CLIENT** USAGE_MCP_EXTERNE (BASSE) | **alerte CLIENT** USAGE_MCP_EXTERNE (BASSE) | **alerte CLIENT** USAGE_MCP_EXTERNE (BASSE) | **alerte CLIENT** USAGE_MCP_EXTERNE (BASSE) | **alerte CLIENT** USAGE_MCP_EXTERNE (BASSE) | **alerte CLIENT** USAGE_MCP_EXTERNE (BASSE) |
| MCP_EXTERNE_INVENTAIRE | inventaire MCP_EXTERNE_INVENTAIRE (INFO) | inventaire MCP_EXTERNE_INVENTAIRE (INFO) | inventaire MCP_EXTERNE_INVENTAIRE (INFO) | inventaire MCP_EXTERNE_INVENTAIRE (INFO) | inventaire MCP_EXTERNE_INVENTAIRE (INFO) | inventaire MCP_EXTERNE_INVENTAIRE (INFO) | inventaire MCP_EXTERNE_INVENTAIRE (INFO) |

Sévérité d'ACCES_SANS_AUTH : celle de la **pire preuve** acceptée du même
serveur : `tools/call` CRITIQUE, `tools/list` HAUTE (un INVENTAIRE_OUTILS_EXPOSE
accepté vaut au moins HAUTE), autre méthode MOYENNE ; BASSE quand la seule
preuve est une requête traitée en erreur (400, 422, erreur JSON-RPC).

### AUTH_ABSENTE, résultat par résultat (consigne du superviseur)

- **ACCEPTE** : seul cas qui lève le constat ACCES_SANS_AUTH.
- **REFUS_AUTH** (401, 403) : aucune alerte ; entrée d'inventaire
  SERVEUR_PROTEGE, et le serveur reçoit `protege = true` dans Neo4j, SEULEMENT
  si aucune requête sans jeton n'y a réussi (sinon : protection partielle,
  mentionnée dans la justification du constat ACCES_SANS_AUTH ; cas réel M9.6).
- **INCONNU** : entrée d'inventaire AUTH_NON_CONCLUSIVE (INFO).
- **ERREUR**, au cas par cas :
  - 2xx avec erreur JSON-RPC : constat ACCES_SANS_AUTH BASSE (la couche MCP a
    traité la requête, donc aucune barrière avant elle) ;
  - 400 ou 422 : constat ACCES_SANS_AUTH BASSE (refus du contenu, après les
    barrières ; vérifié pour le SDK Python seulement) ;
  - 421 : inventaire AUTH_NON_CONCLUSIVE (le Host a été refusé avant toute
    question d'authentification) ; de même un 403 sur une requête qui est AUSSI
    une tentative de rebinding (9B.4 : refus du Host par les SDK TypeScript, même
    sur un serveur ouvert ; avant la correction, ce serveur ouvert était noté
    « protégé ») ;
  - 404, 405, 5xx : inventaire AUTH_NON_CONCLUSIVE.

**Perte assumée et signalée : MCP Inspector 0.13.0 (CVE-2025-49596).** Sans
jeton, le proxy vulnérable du corpus répond `500 {}` puis `404 Session not
found` ; le score A en tirait une alerte HAUTE, le score B un simple inventaire.
Ce 404 vient bien de la recherche de session et non d'une barrière
d'authentification (le proxy corrigé répond 401 au même endroit), mais le seul
moyen de le distinguer d'un 404 « chemin inconnu » est le TEXTE de la réponse,
propre à ce produit : une règle écrite pour un seul cas du corpus de
développement serait du surapprentissage. Décision laissée au superviseur. Les
événements bruts (AUTH_ABSENTE, ERREUR, code 404) restent dans le journal ; la
sonde active n'a PAS été essayée sur cette cible (non vérifié).

### REBINDING_DNS et HTTPS : limite vérifiée dans le laboratoire

Classement (consigne du superviseur) : Host usurpé ACCEPTÉ = constat REBINDING_CONFIRME
HAUTE sur le serveur (faille de type CVE-2025-66414 confirmée) ; REFUSÉ = alerte
client TENTATIVE_REBINDING MOYENNE, serveur sain.

Limite : un serveur MCP servi en HTTPS avec un certificat au nom LÉGITIME bloque le
rebinding côté navigateur, car le navigateur vérifie le certificat contre le nom
de l'attaquant qu'il croit visiter. Vérifié le 2026-11-12, sans navigateur (curl
applique la même vérification du nom), `scripts/verifier_rebinding_https.sh`,
preuves `docs/rebinding_https_m9_7/` :

| Essai contre la cible HTTPS (certificat au nom sentinel-target-mcp-2026-protege) | Résultat |
|---|---|
| nom légitime, certificat vérifié | TLS réussi, 401 (pas de jeton) |
| nom de l'attaquant résolu vers l'IP du serveur (rebinding), certificat vérifié | échec TLS (curl 60, « no alternative certificate subject name matches »), AUCUNE requête HTTP |
| même chose, vérification désactivée (-k) | 401 (prédit : 421 ; la barrière d'authentification passe avant le contrôle du Host sur ce serveur) |

Ce que cela veut dire, et ne veut pas dire :
- la protection tient tant que le certificat ne couvre pas le nom de l'attaquant
  (l'attaquant ne peut pas faire présenter par le serveur un certificat à son nom)
  et que le navigateur vérifie le certificat (les requêtes de script d'une page
  ne proposent pas de passer outre) : comportement des navigateurs NON vérifié
  ici (règle « aucun navigateur ») ;
- elle ne couvre ni les serveurs en HTTP clair (le cas de la plupart des serveurs
  MCP locaux et de la CVE), ni un serveur HTTPS qui accepterait n'importe quel
  nom (certificat générique) ;
- côté détection, HTTPS rend l'en-tête Host INVISIBLE à la sonde passive : les
  tentatives ne sont plus classées. Elles laissent pourtant une trace mesurée :
  la poignée de main vers le serveur interne porte le nom de l'attaquant (SNI
  `mcp-rebind.attaquant.invalid`, 2 poignées de main sur 3). Depuis 9B.6, la règle
  « nom TLS inconnu vers un serveur déclaré » (événement REBINDING_SNI, sondes PCAP
  et Zeek, même jugement de légitimité que REBINDING_DNS) donne l'alerte client
  TENTATIVE_REBINDING (MOYENNE) : le navigateur refuse le certificat, le serveur est
  sain, le poste est à vérifier. Elle exige une politique (serveurs déclarés).

### Paires redondantes traitées (avec justification)

| Paire | Traitement | Justification |
|---|---|---|
| AUTH_ABSENTE et INVENTAIRE_OUTILS_EXPOSE sur la même requête `tools/list` | un seul constat ACCES_SANS_AUTH ; le tools/list devient sa preuve (sévérité au moins HAUTE) | un même fait (requête sans jeton acceptée) comptait deux fois |
| AUTH_ABSENTE répétée sur N requêtes d'un même serveur | un seul constat, N preuves | le problème est le serveur, pas chaque requête |
| HOTES_MULTIPLES et REBINDING_DNS sur le même serveur | HOTES_MULTIPLES devient une preuve du constat (ou de l'alerte client) de rebinding ; seul, il reste un inventaire INFO | plusieurs Host pour une même adresse est le symptôme du rebinding, pas un second problème ; seul, c'est souvent un serveur joint sous un nom et une adresse |
| SERVEUR_PROTEGE et ACCES_SANS_AUTH sur le même serveur | l'inventaire disparaît dans le constat (« protection partielle ») | un serveur qui a servi une requête sans jeton n'est pas protégé, même s'il en a refusé d'autres |
| VERSION_PROTOCOLE_OBSOLETE refusée | inventaire VERSION_OBSOLETE_REFUSEE | un serveur qui refuse une version obsolète se comporte normalement |
| Paires NON fusionnées : SERVEUR_NON_DECLARE et ACCES_SANS_AUTH | deux constats | deux responsables différents (gouvernance : déclarer ; technique : protéger) |
| Paires NON fusionnées : TENTATIVE_* (client) et constat du serveur visé | une alerte client et un constat | deux équipements différents à traiter (le poste, le serveur) |

### Version vulnérable connue et CVE (9B.1)

Une CVE n'est posée que sur le constat VERSION_VULNERABLE_CONNUE : le nom ANNONCÉ par
le serveur identifie sans ambiguïté un paquet npm ou PyPI du registre MCP, et sa
version ANNONCÉE est affectée par une fiche de l'extrait OSV versionné
(datasets/osv-mcp/). Sévérité : celle déclarée par la fiche (LOW BASSE, MODERATE
MOYENNE, HIGH HAUTE, CRITICAL CRITIQUE ; MOYENNE si absente ; CRITIQUE pour un paquet
malveillant). Partout ailleurs (événements, constats génériques, Sigma, Neo4j), les
CVE de produits ne sont plus que des « exemples de la classe » dans la description.
L'identité étant déclarative, le constat demande de confirmer la version installée.

### Identité du serveur (9B.5)

Un constat est identifié par (catégorie, problème, cible) et, si l'identité VISIBLE du
serveur a changé à la même adresse, par l'époque d'identité. Chaque constat de serveur
porte le champ `identite` (nom, version, empreinte du certificat, empreinte des outils)
quand elle est connue ; c'est l'identité vue à cette adresse, déclarative, jamais une
preuve. Un changement donne l'entrée d'inventaire SERVEUR_REMPLACE (INFO).

### Où les constats apparaissent

- **Neo4j** : nœuds `Constat` (A_POUR_CONSTAT depuis le serveur ; A_POUR_ALERTE
  et VISE pour une alerte client ; serveur MCP externe pour l'usage d'un MCP
  public). Les nœuds `Alerte` des événements bruts restent.
- **Tableau de bord** : onglet « Constats » (`/api/constats`, filtres
  `?severite=` et `?inventaire=1`) ; `/api/alertes` reste la vue brute.
- **Agrégation** : `agregation.agreger_constats` (constats par tranche de temps).
- **SIEM (9B.3)** : journal `logs/mcp-rachidar-constats-evenements.log` en AJOUT
  SEUL, une ligne par TRANSITION d'un constat (CREATION, HAUSSE de sévérité,
  CLOTURE après 24 h sans nouvelle preuve, ou disparition) ; règles du manager
  Wazuh `rules/wazuh/mcp_rachidar_rules.xml` (niveau 12 CRITIQUE, 10 HAUTE,
  7 MOYENNE, 4 BASSE, 3 clôture). L'instantané `logs/mcp-rachidar-constats.log`
  reste un état réécrit, à ne pas faire suivre par un SIEM.
- **Sigma** : 18 règles, dont 17 générées par `scripts/generer_regles_constats.py`
  sur la source `mcp-constat` (champs `categorie`, `probleme`, `severite`) ;
  `mcp_hotes_multiples` est DÉPRÉCIÉE (l'indice est devenu une preuve) ;
  `mcp_tls_observe` inchangée. Le pipeline écrit `logs/mcp-rachidar-constats.log`.

Ces sévérités restent des CHOIX de conception, non validés par des analystes :
validation humaine prévue en M13.7.

## Ajouts du 2026-12-16 (après les essais d'évasion)

Principe : la sonde ne se tait jamais. Si quelque chose l'empêche de lire, elle le dit.

| Constat | Sévérité | Quand |
|---|---|---|
| TENTATIVE_EVASION (poste) | MOYENNE | jeu de caractères inhabituel, deux versions des mêmes octets TCP, données après une fausse coupure, nom d'outil illisible, lot trop gros, fragments perdus |
| ACCES_RESULTAT_NON_VU (serveur) | MOYENNE | requête sans jeton dont la réponse n'est pas dans la capture |
| SURVEILLANCE_INTERROMPUE | HAUTE | une période n'a pas été analysée (surcharge) |
| AUTORISATION_PARTAGEE | MOYENNE | une ligne de politique sans port, ou reconnue par un nom, couvre plusieurs serveurs |
| SERVEUR_REMPLACE, serveur déclaré | MOYENNE | un autre logiciel répond à une adresse à laquelle la politique fait confiance (INFO pour un serveur non déclaré) |
| SORTIE_NON_DECLAREE sans réponse vue | MOYENNE au lieu de HAUTE | un seul paquet forgé suffisait à accuser un serveur |
| OUTIL_INTERDIT_EXECUTE sans réponse vue | MOYENNE | on ne sait pas si l'outil a été exécuté |

Une décision humaine (« normal chez nous », « réglé ») change ce que le tableau de bord met en avant. Elle
ne change ni les événements bruts, ni la sévérité, ni ce qui part vers le SIEM.
