#!/usr/bin/env python3
"""
CI : IMPORTE TOUS les modules Python du dépôt (M6.7.3).

Pourquoi : un bug de CHARGEMENT de module (par exemple un dictionnaire de
module qui référence une fonction définie plus bas, NameError à l'import) peut
passer inaperçu si aucun test n'importe le module. C'est arrivé à
analyzer/neo4j_peupler.py. Ce test importe chaque module de analyzer/,
dashboard/ et scripts/ ; il échoue si l'un ne se charge pas. Les scripts sont
tous gardés par `if __name__ == "__main__"` et le dashboard crée ses
connexions paresseusement, donc l'import n'a pas d'effet de bord.
"""

import importlib
import os
import sys

import pytest

RACINE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DOSSIERS = ["analyzer", "dashboard", "scripts"]

for d in DOSSIERS:
    chemin = os.path.join(RACINE, d)
    if chemin not in sys.path:
        sys.path.insert(0, chemin)


def _modules():
    noms = []
    for d in DOSSIERS:
        for f in sorted(os.listdir(os.path.join(RACINE, d))):
            if f.endswith(".py") and not f.startswith("_"):
                noms.append((d, f[:-3]))
    return noms


@pytest.mark.parametrize("dossier,module", _modules())
def test_module_importable(dossier, module):
    # Un échec ici = le module ne se charge pas (syntaxe, NameError au niveau
    # module, import manquant...). Le nom du module en échec apparaît dans le
    # rapport pytest.
    importlib.import_module(module)
