"""MCP-RachiDAR : « que faire ? » pour chaque constat (audit du 2026-12-10).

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
        ["Demandez à la personne qui gère vos noms (DNS) si le nom affiché est à vous.",
         "S'il n'est pas à vous : cherchez quels postes ont envoyé ces requêtes et demandez la mise à jour "
         "du logiciel du serveur (contrôle de l'en-tête Host).",
         "S'il est à vous, et seulement après confirmation : ajoutez-le à la politique (« noms_dns » ou "
         "« domaines_internes »)."],
        "Un nom interne oublié dans la politique produit le même constat."),
    "TENTATIVE_REBINDING": (
        "Un poste a contacté un serveur sous un faux nom. Le serveur n'est pas en cause.",
        ["Vérifiez le poste : quelle page web était ouverte à cette heure ?",
         "Si le nom est bien à vous (confirmé par la personne qui gère vos noms), ajoutez-le à la politique."],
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
    "TENTATIVE_EVASION": (
        "Un échange avec un serveur MCP est écrit d'une façon inhabituelle, qui peut servir à se "
        "cacher des outils de surveillance. La justification dit laquelle.",
        ["Identifiez le poste et le logiciel utilisé à cette heure.",
         "Regardez les autres constats du même serveur : ce que l'outil a pu lire y figure.",
         "Si le serveur est sensible, consultez SES journaux : eux disent ce qu'il a vraiment exécuté.",
         "Escaladez si le poste n'a aucune raison de parler à ce serveur."],
        "Un logiciel défectueux ou un réseau perturbé peut aussi produire ce constat."),
    "SURVEILLANCE_INTERROMPUE": (
        "Il y a eu trop de trafic d'un coup : une période n'a pas été analysée.",
        ["Le fichier de cette période est conservé : analysez-le à part (bouton ou commande « analyser »).",
         "Cherchez quel poste a produit ce trafic : la surcharge peut être volontaire.",
         "Si cela se répète, limitez la surveillance aux ports de vos serveurs MCP."],
        "« Rien trouvé » pendant cette période ne veut rien dire : personne ne regardait."),
    "ACCES_RESULTAT_NON_VU": (
        "Une requête sans jeton est partie vers ce serveur, mais la réponse n'est pas dans la "
        "capture : on ne sait pas si la porte était ouverte.",
        ["Vérifiez que la surveillance voit les deux sens du trafic (réglage du port miroir).",
         "Demandez au responsable si ce serveur exige une authentification."],
        "Ce constat parle d'abord d'un angle mort de la surveillance."),
    "SERVEUR_REMPLACE": (
        "Un autre logiciel répond désormais à l'adresse de ce serveur.",
        ["Demandez au responsable : mise à jour prévue ou remplacement ?",
         "Si personne n'est au courant, traitez le serveur comme inconnu et faites-le vérifier."],
        "Une simple mise à jour change aussi le nom, la version ou la liste d'outils annoncés."),
    "AUTORISATION_PARTAGEE": (
        "Deux serveurs différents profitent de la même ligne de votre politique. Le second est "
        "peut-être légitime, peut-être caché derrière l'autorisation du premier.",
        ["Demandez au responsable de cette ligne s'il connaît les DEUX serveurs.",
         "Donnez une ligne à chacun, avec son adresse ET son port.",
         "Un serveur que personne ne reconnaît se traite comme un serveur non déclaré."],
        "Une machine qui a changé d'adresse produit aussi ce constat."),
    "SERVEUR_NON_DECLARE": (
        "Un serveur MCP tourne sans figurer dans votre politique.",
        ["Trouvez à qui il appartient (adresse, poste, équipe).",
         "Faites confirmer par une DEUXIÈME source : le responsable du service, un ticket, l'inventaire du poste.",
         "Sans confirmation : faites-le arrêter. Escaladez s'il est joignable de l'extérieur.",
         "Confirmé légitime : déclarez-le dans la politique, avec un responsable qui n'est pas le demandeur."],
        "C'est souvent un projet oublié de déclarer ; vérifiez quand même avant de le croire."),
    "OUTIL_INTERDIT_EXECUTE": (
        "Un outil absent de la liste autorisée de ce serveur a été exécuté.",
        ["Lisez le nom de l'outil lettre par lettre : la justification vous prévient s'il imite un outil autorisé.",
         "Demandez au responsable du serveur (pas à l'appelant) si cet outil est nouveau et voulu.",
         "Escaladez si l'outil écrit, supprime ou envoie.",
         "Confirmé légitime : ajoutez-le à « outils_autorises »."],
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
         "Externe et inconnue : escaladez, des données sortent peut-être.",
         "Confirmée par le responsable : ajoutez-la à « sorties_autorisees »."],
        "Une mise à jour automatique ou une sauvegarde produit le même constat."),
    "FREQUENCE_ANORMALE": (
        "Un poste envoie beaucoup de requêtes en peu de temps.",
        ["Identifiez le logiciel et l'utilisateur.",
         "Regardez QUELS outils sont appelés : une aspiration de données se voit là.",
         "Confirmé normal : relevez un peu « frequence » dans la politique, sans l'éteindre."],
        "Un agent d'IA légitime est souvent très actif."),
    "USAGE_MCP_EXTERNE": (
        "Un poste utilise un service MCP public, hors de l'entreprise.",
        ["Demandez à votre responsable si ce service est autorisé chez vous.",
         "Non autorisé : rappelez la règle à l'utilisateur ; escaladez si le poste est sensible.",
         "Autorisé : ajoutez-le à « mcp_externes_autorises »."],
        "L'outil voit l'usage, jamais le contenu : il ne prouve pas une fuite."),
    "VERSION_VULNERABLE_CONNUE": (
        "Le serveur annonce une version qui a une faille publique connue.",
        ["Vérifiez la version RÉELLEMENT installée : un serveur peut annoncer un faux numéro.",
         "Si elle est confirmée, mettez à jour.",
         "Fiche « MAL- » (paquet malveillant) : escaladez toujours."],
        "Une version vulnérable n'est pas une attaque en cours."),
}


# H12 : les explications rassurantes sont justes en moyenne, et c'est exactement ce dont
# profite un fraudeur. Ces signes-là doivent arrêter la main avant « c'est normal ».
_SIGNES_SERVEUR = ["La personne qui demande l'autorisation est aussi le « responsable » indiqué.",
                   "On vous presse, ou on cite un chef sans trace écrite.",
                   "Le serveur est apparu la nuit ou le week-end, ou il est joignable de l'extérieur.",
                   "Un de ses outils écrit, supprime ou envoie des données."]
_SIGNES_POSTE = ["Les requêtes partent quand personne n'est devant le poste.",
                 "Le même poste apparaît dans plusieurs constats différents.",
                 "Les outils appelés n'ont aucun rapport avec le métier de la personne."]
SIGNES = {
    **dict.fromkeys(("ACCES_SANS_AUTH", "SERVEUR_NON_DECLARE", "OUTIL_INTERDIT_EXECUTE", "SERVEUR_REMPLACE",
                     "AUTORISATION_PARTAGEE",
                     "SORTIE_NON_DECLAREE", "REBINDING_CONFIRME"), _SIGNES_SERVEUR),
    **dict.fromkeys(("TENTATIVE_REBINDING", "TENTATIVE_DESYNC", "TENTATIVE_EVASION", "TENTATIVE_OUTIL_INTERDIT",
                     "FREQUENCE_ANORMALE", "USAGE_MCP_EXTERNE"), _SIGNES_POSTE),
}
# H14 : une alerte rattachée à un poste ne désigne pas une personne.
ADRESSE_PAS_PERSONNE = ("Une adresse n'est pas une personne : elle peut être usurpée, partagée ou réattribuée. "
                        "Vérifiez le poste avant de parler à son utilisateur.")


def aide(probleme, rattachement=None):
    """{"sens", "etapes", "attention", "signes", "rappel"} ou None (inventaire : rien à faire)."""
    a = AIDE.get(probleme)
    return {"sens": a[0], "etapes": a[1], "attention": a[2], "signes": SIGNES.get(probleme, []),
            "rappel": ADRESSE_PAS_PERSONNE if rattachement == "client" else ""} if a else None
