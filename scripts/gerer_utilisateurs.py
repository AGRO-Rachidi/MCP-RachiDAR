#!/usr/bin/env python3
"""
MCP-RachiDAR, M10.2 : comptes du tableau de bord.

Les comptes vivent dans un fichier HORS du dépôt (défaut : secrets/comptes.json,
ignoré par Git, droits 600), mots de passe hachés par scrypt (Werkzeug). Le mot de
passe se saisit SANS écho : il n'apparaît ni à l'écran ni dans l'historique.

Usage :
  python scripts/gerer_utilisateurs.py ajouter NOM lecteur|analyste|administrateur
  python scripts/gerer_utilisateurs.py supprimer NOM      (ses sessions ouvertes sont coupées)
  python scripts/gerer_utilisateurs.py lister
  (fichier : variable MCP_RACHIDAR_COMPTES, sinon secrets/comptes.json)
"""

import getpass
import json
import os
import sys

RACINE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(RACINE, "dashboard"))
import securite as sec                                         # noqa: E402

FICHIER = os.environ.get("MCP_RACHIDAR_COMPTES", os.path.join(RACINE, "secrets", "comptes.json"))


def main():
    if len(sys.argv) == 4 and sys.argv[1] == "ajouter":
        mdp = getpass.getpass("Mot de passe (12 caractères au moins) : ")
        if mdp != getpass.getpass("Confirmation : "):
            sys.exit("[ERREUR] les deux saisies diffèrent")
        try:
            code = sec.Comptes(FICHIER).ajouter(sys.argv[2], mdp, sys.argv[3])
        except ValueError as e:
            sys.exit(f"[ERREUR] {e}")
        print(f"compte {sys.argv[2]} ({sys.argv[3]}) enregistré dans {FICHIER}")
        print(f"\nCode de secours, si le mot de passe est oublié :  {code}\n"
              "Notez-le en lieu sûr : il ne sera plus jamais affiché.")
    elif len(sys.argv) == 3 and sys.argv[1] == "supprimer":
        try:
            sec.Comptes(FICHIER).supprimer(sys.argv[2])
        except ValueError as e:
            sys.exit(f"[ERREUR] {e}")
        print(f"compte {sys.argv[2]} supprimé ; ses sessions ouvertes ne valent plus")
    elif len(sys.argv) == 2 and sys.argv[1] == "lister":
        try:
            comptes = json.load(open(FICHIER, encoding="utf-8"))
        except (OSError, ValueError):
            comptes = {}
        for nom, c in sorted(comptes.items()):
            print(f"{nom} : {c['role']}")      # jamais le hachage
    else:
        sys.exit(__doc__)


if __name__ == "__main__":
    main()
