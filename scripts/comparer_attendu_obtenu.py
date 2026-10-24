#!/usr/bin/env python3
"""
MCP-SENTINEL : comparaison entre alertes attendues (étiquettes) et alertes
obtenues (sortie d'une sonde), flux par flux.

Pourquoi : sur une capture réelle, dire "la détection marche" ne suffit pas.
Il faut montrer, requête par requête, ce que les règles devaient lever et ce
qu'elles ont effectivement levé. Les étiquettes sont produites par le script
de génération du trafic (scripts/generer_trafic_demo.sh), indépendamment de
la sonde ; la jointure se fait sur le flux TCP (IP client, port client).

Ce n'est PAS une mesure de performance : le trafic est généré par nous, et
les alertes attendues découlent de la définition même des règles. C'est une
validation fonctionnelle sur trafic réel de laboratoire.

Les alertes de niveau serveur (FREQUENCE_ANORMALE) ne se rattachent à aucun
flux : elles sont listées à part.

Usage :
  python3 scripts/comparer_attendu_obtenu.py etiquettes.csv alertes.jsonl
"""

import csv
import json
import sys
from collections import defaultdict


def alertes_attendues(texte):
    """'AUTH_ABSENTE+INVENTAIRE_OUTILS_EXPOSE' -> ensemble de types.

    'aucune' -> ensemble vide ; une mention entre parenthèses (par exemple
    '(faux positif attendu)') est un commentaire, pas un type d'alerte.
    """
    texte = texte.split("(")[0].strip()
    if texte in ("", "aucune"):
        return set()
    return {t.strip() for t in texte.split("+") if t.strip()}


def comparer(chemin_etiquettes, chemin_alertes):
    obtenues = defaultdict(set)      # (ip, port) -> types
    niveau_serveur = []
    with open(chemin_alertes, encoding="utf-8") as f:
        for ligne in f:
            if not ligne.strip():
                continue
            a = json.loads(ligne)
            if a.get("client_port") in (None, ""):
                niveau_serveur.append(a)
                continue
            cle = (str(a["client_ip"]), str(a["client_port"]))
            obtenues[cle].add(a["type"])

    lignes, conformes = [], 0
    with open(chemin_etiquettes, encoding="utf-8") as f:
        for e in csv.DictReader(f):
            cle = (e["ip_client"], e["port_client"])
            att = alertes_attendues(e["alertes_attendues"])
            obt = obtenues.pop(cle, set())
            ok = att == obt
            conformes += ok
            lignes.append((e, att, obt, ok))
    return lignes, conformes, niveau_serveur, obtenues


def afficher(lignes, conformes, niveau_serveur, orphelines):
    print("| Scénario | Cible | Port client | HTTP | Classe | Attendu | Obtenu | Conforme |")
    print("|----------|-------|-------------|------|--------|---------|--------|----------|")
    for e, att, obt, ok in lignes:
        fmt = lambda s: "+".join(sorted(s)) or "aucune"
        print(f"| {e['scenario']} | {e['cible']} | {e['port_client']} | "
              f"{e['code_http']} | {e['classe']} | {fmt(att)} | {fmt(obt)} | "
              f"{'oui' if ok else 'NON'} |")
    print(f"\n{conformes}/{len(lignes)} flux conformes à l'attendu.")
    if niveau_serveur:
        print("\nAlertes de niveau serveur (non rattachées à un flux) :")
        for a in niveau_serveur:
            print(f"- {a['type']} sur {a.get('serveur_ip')}:{a.get('serveur_port')}"
                  f" ({a.get('detail', '')})")
    if orphelines:
        # Une alerte sur un flux absent des étiquettes signale soit du trafic
        # parasite dans la capture, soit une erreur de jointure : à examiner.
        print("\nAlertes sur des flux NON étiquetés :")
        for cle, types in orphelines.items():
            print(f"- {cle[0]}:{cle[1]} -> {'+'.join(sorted(types))}")


if __name__ == "__main__":
    if len(sys.argv) != 3:
        print(__doc__, file=sys.stderr)
        sys.exit(2)
    afficher(*comparer(sys.argv[1], sys.argv[2]))
