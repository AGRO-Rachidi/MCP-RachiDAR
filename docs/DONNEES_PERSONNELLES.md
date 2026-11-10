# Données personnelles traitées par MCP-SENTINEL (posture DPO, mission 9)

Ce document recense ce que chaque source collecte, la minimisation déjà en
place et ce qui reste à décider. Il n'est PAS un avis juridique : aucun juriste
ne l'a relu (NON VÉRIFIÉ). Avant tout déploiement sur un réseau réel, une
analyse d'impact (AIPD) et l'information préalable des personnes surveillées
sont à prévoir, selon le droit applicable.

| Source | Données personnelles possibles | Minimisation en place | Reste à faire |
|---|---|---|---|
| Sondes passives (PCAP, Zeek) | adresses des postes, noms d'hôte, noms d'outils appelés | jamais le contenu des arguments ni des réponses ; présence de l'authentification seulement (paquet Zeek) | durée de conservation des alertes et des captures |
| Journal de proxy | adresses, Host, méthodes, nom d'outil | PRÉSENCE de l'authentification seulement, jamais sa valeur (vérifié : aucun jeton dans les journaux) | conservation ; accès restreint au journal |
| Sonde active | aucune donnée de personne ; trace de ses requêtes chez les cibles | désactivée par défaut, plages déclarées, journal de chaque requête | cadre légal d'un sondage actif (accord écrit du responsable du réseau) |
| Agent de poste (osquery) | NOM D'UTILISATEUR, chemins de son dossier personnel, lignes de commande | contenu des configurations jamais lu ; lignes de commande expurgées dans les sorties MCP-SENTINEL | les journaux bruts d'osquery gardent la ligne de commande complète ; information des salariés ; postes personnels exclus |
| Noms publics (SNI, DNS, registre) | QUELS services d'IA un salarié utilise | alerte par (poste, nom), sans contenu ; liste blanche des services autorisés | proportionnalité d'une surveillance de l'usage des outils d'IA ; conservation |
| Instantané du registre | noms d'utilisateur GitHub des auteurs (publiés volontairement, CC0) | seuls nom, version, statut et points d'accès conservés | aucun |

Durées de conservation : non fixées par MCP-SENTINEL. Proposition à discuter
avec le DPO de l'organisation : alertes 12 mois, captures brutes 7 jours,
journaux bruts d'osquery selon la politique de journalisation existante.
