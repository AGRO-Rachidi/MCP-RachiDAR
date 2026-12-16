"""MCP-RachiDAR : qui a changé la politique, et quoi (rapport humain, H2).

Un serveur fantôme disparaît des constats dès qu'on l'ajoute à la politique. Rien ne doit
l'empêcher (c'est le but de la politique), mais cela doit se VOIR : à chaque analyse, on
compare la politique à la précédente et on note les différences dans le journal scellé."""

import hashlib
import json
import os


def empreinte(chemin):
    """Empreinte courte du fichier, ou None sans politique."""
    try:
        with open(chemin, "rb") as f:
            return hashlib.sha256(f.read()).hexdigest()[:16]
    except (OSError, TypeError):
        return None


def photo(donnees):
    """Ce qui compte dans une politique, en {intitulé: valeur texte}."""
    p = {}
    for k, v in (donnees if isinstance(donnees, dict) else {}).items():
        if k != "serveurs":
            p[f"réglage {k}"] = json.dumps(v, ensure_ascii=False, sort_keys=True, default=str)
    serveurs = donnees.get("serveurs") if isinstance(donnees, dict) else None
    for i, s in enumerate(serveurs if isinstance(serveurs, list) else [], 1):
        if isinstance(s, dict):
            p[f"serveur {s.get('nom') or i} ({s.get('ip') or 'sans adresse'}:{s.get('port') or 'tous ports'})"] = \
                json.dumps(s, ensure_ascii=False, sort_keys=True, default=str)
    return p


def differences(avant, apres):
    """Phrases courtes : ce qui a été ajouté, retiré, modifié."""
    return ([f"ajout : {k}" for k in apres if k not in avant] + [f"retrait : {k}" for k in avant if k not in apres]
            + [f"modification : {k}" for k in apres if k in avant and avant[k] != apres[k]])


def comparer_a_la_precedente(donnees, memo):
    """Différences avec la dernière politique vue (fichier memo), puis la mémorise.
    Au tout premier passage : liste vide (rien à comparer)."""
    nouvelle = photo(donnees)
    try:
        with open(memo, encoding="utf-8") as f:
            ancienne = json.load(f)
    except (OSError, ValueError):
        ancienne = None
    os.makedirs(os.path.dirname(os.path.abspath(memo)), exist_ok=True)
    with os.fdopen(os.open(memo, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600), "w", encoding="utf-8") as f:
        json.dump(nouvelle, f, ensure_ascii=False)
    return differences(ancienne, nouvelle) if isinstance(ancienne, dict) else []
