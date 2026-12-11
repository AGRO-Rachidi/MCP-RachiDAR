"""Chargement du fichier .env (audit d'expérience utilisateur du 2026-12-10).

Pourquoi : le tableau de bord et le peuplement de Neo4j lisaient l'environnement, mais
personne n'y versait .env. L'utilisateur qui avait tout bien rempli voyait « Neo4j
indisponible » et perdait sa session à chaque redémarrage, sans explication.
Bibliothèque standard seulement : une dépendance de plus pour lire des « CLE=valeur »
ne se justifie pas.
"""

import os
import stat
import sys

RACINE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def lire(chemin):
    """{clé: valeur} d'un fichier .env. Lignes vides, commentaires et « export » tolérés."""
    valeurs = {}
    try:
        with open(chemin, encoding="utf-8") as f:
            lignes = f.read().splitlines()
    except OSError:
        return valeurs
    for ligne in lignes:
        ligne = ligne.strip()
        if ligne.startswith("export "):
            ligne = ligne[7:].lstrip()
        cle, egal, valeur = ligne.partition("=")
        cle, valeur = cle.strip(), valeur.strip()
        if not egal or not cle.isidentifier():
            continue
        if len(valeur) >= 2 and valeur[0] == valeur[-1] and valeur[0] in "\"'":
            valeur = valeur[1:-1]
        valeurs[cle] = valeur
    return valeurs


def charger(chemin=None):
    """Verse .env dans l'environnement. Une variable DÉJÀ définie n'est jamais remplacée
    (l'utilisateur qui écrit FLASK_PORT=8000 sur sa ligne de commande a le dernier mot)."""
    if os.environ.get("MCP_RACHIDAR_SANS_ENV"):      # tests : résultat indépendant du poste
        return
    chemin = chemin or os.path.join(RACINE, ".env")
    valeurs = lire(chemin)
    if valeurs and os.stat(chemin).st_mode & (stat.S_IRWXG | stat.S_IRWXO):
        print(f"[ATTENTION] {chemin} contient des mots de passe et d'autres comptes peuvent le "
              f"lire. Corrigez : chmod 600 {chemin}", file=sys.stderr)
    for cle, valeur in valeurs.items():
        if valeur:
            os.environ.setdefault(cle, valeur)
