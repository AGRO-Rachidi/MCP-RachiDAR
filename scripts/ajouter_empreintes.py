#!/usr/bin/env python3
"""
MCP-RachiDAR, M10.5 : ajoute les empreintes SHA-256 à une liste de versions résolues.

Pourquoi : « pip-compile --generate-hashes » a échoué quatre fois sur un réseau lent
(délais dépassés sur files.pythonhosted.org). La résolution SEULE prend une minute ;
les empreintes, elles, sont publiées par PyPI (API JSON, champ digests.sha256) : on les
lit sans télécharger les paquets. Même confiance qu'avec pip-compile : on fige ce que
PyPI publie aujourd'hui, et pip refuse ensuite tout fichier différent.
Arrêt NET à la moindre anomalie (version non figée, réponse absente, aucun fichier) :
jamais de verrou partiel.

Usage :
  pip-compile --strip-extras --allow-unsafe --no-header -o versions.txt requirements-dev.txt ...
  python scripts/ajouter_empreintes.py versions.txt requirements-ci.lock
"""

import json
import re
import sys
import time
import urllib.request


def empreintes(nom, version):
    """SHA-256 de tous les fichiers publiés de cette version (toutes plateformes)."""
    url = f"https://pypi.org/pypi/{nom}/{version}/json"
    for essai in range(5):
        try:
            with urllib.request.urlopen(url, timeout=60) as r:
                fichiers = json.load(r)["urls"]
            break
        except OSError as e:            # URLError et délais dépassés compris
            if essai == 4:
                sys.exit(f"[ARRET] {nom}=={version} : {e}")
            time.sleep(2 * (essai + 1))
    h = sorted({f["digests"]["sha256"] for f in fichiers})
    if not h or not all(re.fullmatch(r"[0-9a-f]{64}", x) for x in h):
        sys.exit(f"[ARRET] {nom}=={version} : empreintes absentes ou invalides")
    return h


def verrouiller(texte, source=empreintes):
    sortie = []
    for ligne in texte.splitlines():
        if not ligne.strip() or ligne.lstrip().startswith("#"):
            sortie.append(ligne)
            continue
        m = re.fullmatch(r"([A-Za-z0-9_.\-]+)==([^\s;]+)(\s*;.*)?", ligne.strip())
        if not m:
            sys.exit(f"[ARRET] ligne non figée : {ligne}")
        h = source(m.group(1), m.group(2))
        sortie.append(" \\\n".join([ligne.strip()] + [f"    --hash=sha256:{x}" for x in h]))
    return "\n".join(sortie) + "\n"


def main():
    if len(sys.argv) != 3:
        sys.exit(__doc__)
    resultat = verrouiller(open(sys.argv[1], encoding="utf-8").read())
    with open(sys.argv[2], "w", encoding="utf-8") as f:
        f.write("# Verrou généré : versions par pip-compile, empreintes par "
                "scripts/ajouter_empreintes.py (API JSON de PyPI).\n" + resultat)
    print(f"{sys.argv[2]} : {resultat.count('==')} paquets, {resultat.count('--hash=')} empreintes")


if __name__ == "__main__":
    main()
