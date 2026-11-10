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
