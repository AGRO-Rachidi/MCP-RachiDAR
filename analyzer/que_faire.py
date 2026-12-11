"""MCP-SENTINEL : « que faire ? » pour chaque constat (audit du 2026-12-10).

Pourquoi : un constat qui ne dit pas quoi faire laisse seul l'analyste débutant. Version
COURTE des fiches de docs/FICHES_ANALYSTE.md, affichée à côté du constat (tableau de bord et
ligne de commande). Chaque entrée : ce que ça veut dire, quoi faire dans l'ordre, et ce qu'il
ne faut PAS en conclure.
"""

AIDE = {
    "ACCES_SANS_AUTH": (
        "Ce serveur répond à n'importe qui, sans mot de passe ni jeton.",
        ["Regardez les « appelants » : sont-ils connus ? et les outils appelés : agissent-ils (écrire, "
         "supprimer, envoyer) ou lisent-ils seulement ?",
         "Prévenez le responsable du serveur et demandez qu'il exige une authentification.",
         "En attendant, limitez l'accès réseau aux postes qui en ont besoin.",
         "Escaladez si un outil qui agit a été appelé par un poste inconnu."],
        "La porte est ouverte ; cela ne prouve pas que quelqu'un de malveillant est entré."),
    "REBINDING_CONFIRME": (
        "Le serveur accepte des requêtes adressées à un autre nom que le sien : une page web piégée "
        "pourrait le piloter depuis le navigateur d'un salarié.",
        ["Le nom affiché est-il un nom interne à vous ? Si oui, ajoutez-le à la politique "
         "(« noms_dns » ou « domaines_internes ») : c'est un faux positif.",
         "Sinon, demandez la mise à jour du logiciel du serveur (contrôle de l'en-tête Host).",
         "Recherchez quels postes ont envoyé ces requêtes."],
        "Un nom interne oublié dans la politique produit le même constat."),
    "TENTATIVE_REBINDING": (
        "Un poste a contacté un serveur sous un faux nom. Le serveur n'est pas en cause.",
        ["Vérifiez le poste : quelle page web était ouverte à cette heure ?",
         "Si le nom est à vous, ajoutez-le à la politique."],
        "L'utilisateur du poste est le plus souvent la VICTIME d'une page piégée, pas l'attaquant."),
    "DESYNC_ACCEPTEE": (
        "Le serveur exécute des requêtes dont l'étiquette (en-têtes) contredit le contenu : un filtre "
        "qui ne lit que l'étiquette se laisse tromper.",
        ["Demandez la mise à jour du logiciel du serveur (il doit refuser ces requêtes).",
         "Vérifiez si une passerelle filtre sur les en-têtes devant ce serveur : elle est contournable."],
        "Une requête contradictoire peut aussi venir d'un logiciel client défectueux."),
    "TENTATIVE_DESYNC": (
        "Un poste a envoyé une requête contradictoire, que le serveur a refusée.",
        ["Identifiez le logiciel utilisé sur ce poste à cette heure."],
        "Cause la plus probable : un outil défectueux."),
    "SERVEUR_NON_DECLARE": (
        "Un serveur MCP tourne sans figurer dans votre politique.",
        ["Trouvez à qui il appartient (adresse, poste, équipe).",
         "S'il est légitime : déclarez-le dans la politique.",
         "Sinon : faites-le arrêter. Escaladez s'il est joignable de l'extérieur."],
        "C'est souvent un projet oublié de déclarer, rarement une attaque."),
    "OUTIL_INTERDIT_EXECUTE": (
        "Un outil absent de la liste autorisée de ce serveur a été exécuté.",
        ["Cet outil est-il nouveau et légitime ? Si oui, ajoutez-le à « outils_autorises ».",
         "Sinon, contactez l'appelant et le responsable du serveur.",
         "Escaladez si l'outil écrit, supprime ou envoie."],
        "Une mise à jour du serveur ajoute parfois des outils sans prévenir."),
    "TENTATIVE_OUTIL_INTERDIT": (
        "Un poste a demandé un outil non autorisé ; le serveur a refusé.",
        ["Vérifiez que la politique est à jour, puis demandez au poste pourquoi."],
        "Souvent un client mal configuré."),
    "VERSION_OBSOLETE_ACCEPTEE": (
        "Le serveur parle encore une version du protocole que votre politique n'accepte plus.",
        ["Planifiez sa mise à jour avec son responsable."],
        "Ce n'est pas une attaque."),
    "SORTIE_NON_DECLAREE": (
        "Le serveur s'est connecté de lui-même à une destination imprévue.",
        ["Identifiez la destination : est-elle interne ? connue ?",
         "Légitime : ajoutez-la à « sorties_autorisees ».",
         "Externe et inconnue : escaladez, des données sortent peut-être."],
        "Une mise à jour automatique ou une sauvegarde produit le même constat."),
    "FREQUENCE_ANORMALE": (
        "Un poste envoie beaucoup de requêtes en peu de temps.",
        ["Identifiez le logiciel et l'utilisateur.",
         "Si c'est normal chez vous, relevez « frequence » dans la politique."],
        "Un agent d'IA légitime est souvent très actif."),
    "USAGE_MCP_EXTERNE": (
        "Un poste utilise un service MCP public, hors de l'entreprise.",
        ["Ce service est-il autorisé ? Si oui, ajoutez-le à « mcp_externes_autorises ».",
         "Sinon, rappelez la règle à l'utilisateur ; escaladez si le poste est sensible."],
        "L'outil voit l'usage, jamais le contenu : il ne prouve pas une fuite."),
    "VERSION_VULNERABLE_CONNUE": (
        "Le serveur annonce une version qui a une faille publique connue.",
        ["Vérifiez la version RÉELLEMENT installée : un serveur peut annoncer un faux numéro.",
         "Si elle est confirmée, mettez à jour.",
         "Fiche « MAL- » (paquet malveillant) : escaladez toujours."],
        "Une version vulnérable n'est pas une attaque en cours."),
}


def aide(probleme):
    """{"sens", "etapes", "attention"} ou None (inventaire : rien à faire)."""
    a = AIDE.get(probleme)
    return {"sens": a[0], "etapes": a[1], "attention": a[2]} if a else None
