"""Configuration pytest : rend analyzer/ et tests/ importables."""
import os
import sys

RACINE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
# Les tests ne dépendent pas du .env de la machine.
os.environ["MCP_RACHIDAR_SANS_ENV"] = "1"
sys.path.insert(0, os.path.join(RACINE, "analyzer"))
sys.path.insert(0, os.path.join(RACINE, "tests"))


# --- Garde-fou (2026-12-16) : aucun test n'écrit dans les dossiers de l'utilisateur ----------
# Vécu : un remplacement raté dans un test a écrit une fausse politique dans policy/.

import os as _os                                                    # noqa: E402

import pytest as _pytest                                            # noqa: E402

_RACINE = _os.path.dirname(_os.path.dirname(_os.path.abspath(__file__)))


def _etat_utilisateur():
    vus = {}
    for d in ("policy", "secrets", "logs"):
        for base, _sous, noms in _os.walk(_os.path.join(_RACINE, d)):
            for n in noms:
                c = _os.path.join(base, n)
                # tableau.log, securite.jsonl : un vrai tableau de bord peut tourner à côté.
                if n not in ("tableau.log", "tableau.pid", "securite.jsonl"):
                    try:
                        vus[c] = _os.stat(c).st_mtime_ns
                    except OSError:
                        pass
    return vus


@_pytest.fixture(scope="session", autouse=True)
def _fichiers_de_l_utilisateur_intacts():
    avant = _etat_utilisateur()
    yield
    apres = _etat_utilisateur()
    changes = sorted(c for c in set(avant) | set(apres) if avant.get(c) != apres.get(c))
    assert not changes, f"des tests ont touché aux fichiers de l'utilisateur : {changes}"
