# Protocole de collecte de trafic MCP consenti

Statut : PROTOCOLE RÉDIGÉ, NON EXÉCUTÉ. La collecte sera organisée plus
tard par AGRO, auprès de volontaires. Ce document fixe à l'avance ce qui sera
collecté, comment et sous quelles garanties, pour que la collecte soit
évaluable par un comité d'éthique ou un relecteur avant de commencer.

Points à faire valider avant toute collecte : base légale applicable au pays
de chaque participant (par exemple RGPD dans l'Union européenne, loi
n° 2017-20 portant code du numérique au Bénin), et, si une institution
participe, son comité d'éthique ou son délégué à la protection des données.
Ce document n'est pas un avis juridique.

## 1. Objectif

Constituer un trafic MCP réel, produit par des agents et serveurs MCP en
usage normal, pour :

1. remplacer la calibration de laboratoire du seuil de fréquence par une
   baseline (docs/FAUX_POSITIFS.md) ;
2. mesurer les faux positifs de MCP-SENTINEL sur du trafic MCP réel bénin ;
3. observer la répartition réelle des versions du protocole et des
   comportements (authentification, en-têtes 2026-07-28).

Ce n'est PAS une surveillance des personnes : l'unité d'analyse est le flux
MCP, pas l'utilisateur.

## 2. Données collectées

Seulement des MÉTADONNÉES protocolaires, extraites sur le poste ou le
réseau du participant par le paquet `zeek-mcp-sentinel`, jamais la capture
brute :

| Donnée | Exemple | Pourquoi |
|--------|---------|----------|
| horodatage de la requête (arrondi à la seconde) | 2027-02-03T10:12:07Z | fréquence, durée de vie |
| adresses IP client et serveur, PSEUDONYMISÉES (section 4) | c-17, s-03 | regrouper les flux sans identifier |
| port serveur | 8080 | inventaire |
| méthode HTTP, URI de l'endpoint (chemin seul, sans paramètres) | POST /mcp | présence MCP |
| code de réponse HTTP | 200 | résultat (ACCEPTE / REJETE) |
| présence d'un en-tête d'authentification (vrai / faux) | true | AUTH_ABSENTE |
| méthode JSON-RPC | tools/call | toutes les règles |
| nom de l'outil appelé | read_query | OUTIL_NON_AUTORISE |
| en-têtes MCP-Protocol-Version, Mcp-Method, Mcp-Name | 2026-07-28 | époque, désynchronisation |
| Host déclaré, PSEUDONYMISÉ s'il s'agit d'un nom interne | h-05 | REBINDING_DNS |

## 3. Données EXCLUES (jamais collectées)

- le contenu des requêtes et des réponses : corps JSON-RPC, arguments des
  outils, résultats, prompts, fichiers ;
- toute valeur d'en-tête d'authentification (jetons, clés, cookies) ;
- les en-têtes non listés en section 2 (User-Agent compris) ;
- les paramètres d'URL ;
- le trafic non MCP (seuls les flux vers un endpoint MCP sont retenus) ;
- toute donnée d'identité : nom, e-mail, compte, nom de machine.

Ces exclusions sont TECHNIQUES, pas seulement déclaratives : le paquet Zeek
ne journalise pas ces champs (vérifié par les tests du dépôt).

## 4. Anonymisation des adresses

- Pseudonymisation par HMAC-SHA256 des adresses IP et des noms d'hôte
  internes, avec une clé secrète propre à la collecte, générée sur la
  machine du participant et jamais transmise ni conservée par AGRO. Les
  pseudonymes sont stables pendant la collecte (pour suivre un serveur)
  mais irréversibles sans la clé.
- Conservation de la seule information utile à l'analyse : adresse privée
  ou publique (classe), même sous-réseau ou non.
- Détruire la clé à la fin de la collecte rend la pseudonymisation
  définitive (anonymisation au sens pratique).

Limite assumée : des métadonnées de trafic peuvent rester ré-identifiantes
par recoupement (horaires, rythme). D'où l'arrondi des horodatages, la durée
de conservation limitée et l'interdiction de publier les données brutes
(section 6).

## 5. Durée

- Collecte : 14 jours maximum par participant.
- Conservation des métadonnées pseudonymisées : 12 mois après la fin de la
  collecte, puis suppression.
- Résultats agrégés (comptages, distributions, seuils) : conservés et
  publiables sans limite, car ils ne portent sur aucune personne.

## 6. Diffusion

- Publication : uniquement des résultats AGRÉGÉS.
- Les métadonnées pseudonymisées ne sont pas publiées. Un partage avec un
  relecteur se ferait sur demande, sous accord écrit de non-ré-identification.

## 7. Procédure de retrait

- Le participant peut se retirer à tout moment, sans justification, par un
  simple message à AGRO.
- Effet : arrêt immédiat de la collecte, puis suppression de ses données
  sous 30 jours, et confirmation écrite de la suppression.
- Limite : les résultats agrégés déjà publiés ne peuvent pas être retirés ;
  ils ne permettent pas d'identifier un participant.

## 8. Sécurité

- Données chiffrées au repos (volume chiffré) et en transit.
- Accès réservé à AGRO ; aucune copie sur un service en nuage tiers.
- Aucune collecte sur un réseau dont le participant n'est pas responsable
  ou sans l'accord écrit de son responsable (employeur, établissement).

## 9. Formulaire de consentement

> **Participation volontaire à une collecte de métadonnées de trafic MCP
> (projet de recherche MCP-SENTINEL)**
>
> Responsable : Rachidi Tchêgoun AGRO, contact : [adresse à compléter].
>
> **But.** Le projet MCP-SENTINEL étudie la détection, sur le réseau, des
> serveurs MCP (Model Context Protocol) vulnérables ou non déclarés. Votre
> participation aide à mesurer le comportement normal de ces serveurs.
>
> **Ce qui est collecté.** Pendant au plus 14 jours, et seulement pour les
> échanges avec des serveurs MCP : la date et l'heure (à la seconde près),
> des pseudonymes de vos adresses réseau, la méthode et le nom de l'outil
> appelés, la version du protocole, le code de réponse, et la présence (oui
> ou non) d'un en-tête d'authentification.
>
> **Ce qui n'est JAMAIS collecté.** Le contenu de vos échanges (questions,
> réponses, fichiers, arguments des outils), vos mots de passe, jetons ou
> clés, votre nom, votre adresse e-mail, le nom de votre machine, et tout
> trafic qui n'est pas du MCP.
>
> **Protection.** Vos adresses sont remplacées par des pseudonymes à l'aide
> d'une clé qui reste sur votre machine et sera détruite en fin de collecte.
> Les données sont chiffrées, accessibles au seul responsable, conservées 12
> mois puis supprimées. Seuls des résultats agrégés (des comptages) seront
> publiés.
>
> **Vos droits.** Votre participation est volontaire. Vous pouvez vous retirer
> à tout moment, sans justification, par simple message au responsable : la
> collecte s'arrête et vos données sont supprimées sous 30 jours, avec
> confirmation écrite. Les résultats agrégés déjà publiés ne peuvent pas être
> retirés mais ne permettent pas de vous identifier.
>
> **Réseau.** Je confirme être responsable du réseau et des machines
> concernés, ou disposer de l'accord écrit de leur responsable.
>
> ☐ J'ai lu et compris ce document et j'accepte de participer.
>
> Nom : ____________________   Date : ____________   Signature : ____________
>
> (Le nom et la signature figurent uniquement sur ce formulaire, conservé
> séparément des données et jamais associé aux pseudonymes.)
