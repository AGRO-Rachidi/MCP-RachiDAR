"""
MCP-RachiDAR : à qui appartient un port local ? (2026-12-15, pentest W5 et W6)

Pourquoi : sur une machine partagée, un autre compte peut occuper un port avant nous.
Il pourrait alors recevoir le mot de passe de la base (port 7687) ou servir une fausse
page de connexion à la place du tableau de bord (port 5000). Avant de faire confiance à
un port, on regarde QUEL compte du système l'écoute.

Comment : Linux publie dans /proc/net/tcp et /proc/net/tcp6 chaque socket avec l'uid de
son propriétaire. Aucun droit particulier n'est nécessaire, et un compte ordinaire ne
peut pas se faire passer pour root (uid 0) ni pour nous. Ailleurs que sous Linux, on ne
sait pas répondre : la fonction rend None et l'appelant décide.
"""

import os

_ECOUTE = "0A"          # état TCP_LISTEN dans /proc/net/tcp


def uids_a_l_ecoute(port):
    """Ensemble des uid qui écoutent ce port TCP (toutes adresses), ou None si inconnu."""
    trouves = set()
    lu = False
    for fichier in ("/proc/net/tcp", "/proc/net/tcp6"):
        try:
            with open(fichier, encoding="ascii") as f:
                next(f, None)                       # ligne d'en-tête
                lu = True
                for ligne in f:
                    champs = ligne.split()
                    if len(champs) < 8 or champs[3] != _ECOUTE:
                        continue
                    if int(champs[1].rsplit(":", 1)[1], 16) == int(port):
                        trouves.add(int(champs[7]))
        except (OSError, ValueError, IndexError):
            continue
    return trouves if lu else None


def port_sur(port, uids_acceptes):
    """Faux si un compte NON accepté écoute ce port ; None si on ne peut pas savoir.

    Aucun écouteur visible n'est pas suspect : Docker peut publier un port par une
    simple règle du noyau (sans programme qui écoute), qu'un compte ordinaire ne peut
    pas poser. Seul un écouteur d'un autre compte trahit une usurpation."""
    uids = uids_a_l_ecoute(port)
    if uids is None:
        return None
    return uids <= set(uids_acceptes)


def moi():
    return os.getuid() if hasattr(os, "getuid") else None
