# Fiches réflexes pour l'analyste (sorties de la mission 9)

Pour un analyste SOC de niveau 1. Une fiche par sortie : ce qu'elle veut dire,
quoi vérifier d'abord, ce qu'il ne faut PAS en conclure, quand escalader.

## MCP_EXTERNE_UTILISE (usage d'un serveur MCP public)

- **Sens** : un poste a contacté (`sni`) ou résolu (`dns`) un nom publié dans le
  registre MCP officiel. Des données ont pu partir vers un outil d'IA externe.
- **Vérifier** : `nom_evocateur_mcp` (faux = nom générique, souvent un simple
  site web : par exemple `huggingface.co`, publié comme point d'accès MCP) ;
  `preuve` (`dns` seul = simple résolution) ; le service est-il autorisé par
  l'organisation (sinon, l'ajouter à `mcp_externes_autorises` après décision) ?
- **Ne pas conclure** : à une fuite de données. L'alerte voit l'usage, jamais le
  contenu.
- **Escalader** : nom évocateur, preuve `sni`, poste sensible (direction,
  finance, R&D), service non autorisé, et volume ou répétition anormaux.

## Sonde active : MCP_CONFIRME, MCP_PROTEGE, INDETERMINE

- **MCP_CONFIRME** : un serveur MCP répond SANS authentification. Vérifier qu'il
  est déclaré dans la politique ; sinon, c'est un serveur fantôme : identifier
  le propriétaire (adresse, poste, équipe). Escalader s'il est joignable depuis
  des zones non maîtrisées.
- **MCP_PROTEGE** : serveur qui exige OAuth (confiance moyenne : toute API OAuth
  ressemble à cela). Pas d'urgence ; inventaire.
- **INDETERMINE** : la cible refuse sans dire pourquoi (souvent 421, protection
  anti-rebinding). Croiser avec les autres sources (fusion) ; ne pas relancer la
  sonde en boucle (plafond, journal).
- **Ne jamais** élargir les plages de la sonde sans accord écrit : sonder hors
  périmètre est un acte, pas une observation.

## Serveur de poste (osquery) : SERVEUR_POSTE_OBSERVE, CONFIG_MCP_POSTE

- **Sens** : un poste géré héberge un serveur MCP (processus) ou un client MCP
  configuré (fichier). Normal sur un poste de développeur.
- **Vérifier en priorité** : `expose_reseau = true` : le serveur écoute sur toutes
  les interfaces et peut être joint depuis le réseau (risque de rebinding et
  d'accès non authentifié, voir CVE-2025-49596 dans docs/REFERENCES.md).
- **Ne pas conclure** : à une malveillance. Le contenu des configurations n'est
  pas lu ; la ligne de commande est expurgée.
- **Escalader** : serveur exposé au réseau, sans authentification, sur un poste
  non destiné au développement.

## Serveur fusionné : SERVEUR_FUSIONNE

- **Sens** : un même serveur vu par plusieurs sources. `corrobore = true` : deux
  familles de sources indépendantes au moins.
- **Vérifier** : `authentification = contradictoire` (des sources se
  contredisent : regarder chaque source) ; `exposition` contient `reseau`.
- **Ne pas conclure** : qu'un serveur NON corroboré est faux. Beaucoup de
  serveurs n'ont qu'une source (par exemple un serveur stdio de poste).

## Constats et alertes client (depuis M9.7)

Depuis M9.7, l'onglet « Constats » du tableau de bord (`/api/constats`) remplace
la liste des événements bruts. Champs utiles sur chaque ligne : `probleme`,
`severite`, `cible` (serveur, ou poste pour une alerte client), `appelants`,
`outils_listes`, `outils_appeles` (noms seulement), `premiere` et `derniere`
observation, `justification`, `preuves` (échantillon de 20 événements bruts ;
le reste est dans le journal brut, `/api/alertes`). Principe : docs/SEVERITE.md.

### Constat ACCES_SANS_AUTH (un serveur répond à n'importe qui)

- **Sens** : au moins une requête SANS jeton a été servie. Sévérité = pire preuve :
  CRITIQUE si un outil a été APPELÉ, HAUTE si la liste des outils a été donnée,
  MOYENNE si seules d'autres méthodes ont été servies (initialize par exemple),
  BASSE si la seule preuve est une requête traitée en erreur (400, erreur JSON-RPC).
- **Vérifier** : `outils_appeles` (qu'est-ce qui a été exécuté ?), `appelants`
  (qui ? postes connus ou inattendus ?), le serveur est-il déclaré, est-il
  joignable depuis des zones non maîtrisées ? La `justification` dit si une
  partie des requêtes était refusée (« protection partielle »).
- **Ne pas conclure** : à une compromission. Un serveur de développement ouvert
  sur un poste isolé est fréquent ; le constat dit « porte ouverte », pas
  « intrus entré ».
- **Escalader** : CRITIQUE avec un outil qui écrit ou agit (arrêter, supprimer,
  envoyer), appelant inconnu, ou serveur exposé hors de son réseau.

### Constat REBINDING_CONFIRME et alerte client TENTATIVE_REBINDING

- **REBINDING_CONFIRME (serveur)** : le serveur a ACCEPTÉ une requête dont le nom
  d'hôte n'est pas le sien. Faille de la classe CVE-2025-66414 : une page web
  peut piloter ce serveur depuis le navigateur d'un salarié. Vérifier d'abord
  que le nom n'est pas simplement un nom interne légitime oublié dans la
  politique (faux positif connu L08, docs/ECRIRE_SA_POLITIQUE.md). Escalader si
  le nom est externe ou inconnu.
- **TENTATIVE_REBINDING (poste à vérifier, souvent victime d'une page piégée)** :
  le serveur a REFUSÉ. Le serveur est
  sain. Le poste a envoyé un nom d'hôte piégé : le plus souvent, un salarié a
  ouvert une page web malveillante, il est VICTIME, pas attaquant. Vérifier
  l'historique de navigation du poste (avec la procédure interne) et
  rechercher la page. Ne pas traiter l'utilisateur comme suspect sans autre
  élément.

### Constat DESYNC_ACCEPTEE et alerte client TENTATIVE_DESYNC

- **DESYNC_ACCEPTEE (serveur)** : le serveur a exécuté une requête dont les
  en-têtes annoncent une chose et le corps en fait une autre. Une passerelle qui
  filtre sur les en-têtes est contournable : signaler à l'équipe du serveur
  (mise à jour du SDK). Escalader si une passerelle de filtrage est en place.
- **TENTATIVE_DESYNC (poste à vérifier)** : requête contradictoire refusée. Un
  client normal n'en produit pas. Causes possibles : outil ou client défectueux,
  ou page piégée passée par un rebinding (hors rebinding, une page web ne peut
  pas envoyer les en-têtes Mcp-* vers un autre site sans l'accord du serveur,
  règle CORS). Identifier le logiciel du poste avant de conclure.

### Constats de gouvernance : SERVEUR_NON_DECLARE, OUTIL_INTERDIT_EXECUTE, SORTIE_NON_DECLAREE, VERSION_OBSOLETE_ACCEPTEE

- **Sens** : écart à la politique de l'organisation, pas forcément une attaque.
- **Vérifier** : la politique est-elle à jour (serveur ou outil légitime oublié) ?
  Qui est le propriétaire (`responsable` dans la politique) ?
- **Escalader** : outil interdit exécuté qui agit, sortie vers une adresse
  externe inconnue (exfiltration possible), serveur fantôme exposé.

### Alerte client FREQUENCE_ANORMALE

- Un poste dépasse le seuil de requêtes MCP par fenêtre de 10 s. Souvent un agent
  légitime très actif ; vérifier le logiciel et l'utilisateur avant d'escalader.
  Limite : en démonstration en direct, une rafale coupée par une frontière de
  fragment de 5 s peut passer inaperçue (objection 20).

### Inventaire (non présenté par défaut, `?inventaire=1`)

- SERVEUR_PROTEGE (exige un jeton : sain), VERSION_OBSOLETE_REFUSEE,
  IDENTITES_HOTE_MULTIPLES, AUTH_NON_CONCLUSIVE (ni succès ni refus
  d'authentification). Pas d'action, SAUF AUTH_NON_CONCLUSIVE sur un MCP
  Inspector : la version vulnérable 0.13.0 (CVE-2025-49596) répond « 404 Session
  not found » sans jeton et n'apparaît QUE là (objection 19). Vérifier la
  version de tout MCP Inspector inventorié.
