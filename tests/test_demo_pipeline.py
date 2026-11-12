"""
Non-régression du correctif M9.7 de la démo en continu (règle 8).

Défaut corrigé : la démo recopiait à chaque cycle le fragment ENTIER dans le
journal cumulatif, alors que zeek_parser.py AJOUTE au fichier -l : chaque
événement était recopié à tous les cycles suivants (5 677 lignes pour 152
événements uniques). On rejoue ici plusieurs cycles de scripts/lib_demo_pipeline.sh
avec un analyseur FACTICE qui imite ce comportement d'ajout (une alerte par
ligne Zeek, écrite en mode « a ») ; chaque ligne Zeek doit donner UNE ligne
du journal cumulatif, ni plus, ni moins.
"""

import os
import stat
import subprocess
import sys

RACINE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

FAUX_PY = """#!/usr/bin/env bash
# Analyseur factice : « $1 » vaut analyzer/zeek_parser.py ; lit le fragment ($2)
# et AJOUTE une alerte par ligne au fichier -l, comme le vrai (mode "a").
frag="$2"; shift 2
while [ $# -gt 0 ]; do
  case "$1" in -l) sortie="$2"; shift 2;; -g) graphe="$2"; shift 2;; *) shift;; esac
done
while IFS= read -r l; do echo "{\\"ligne\\":\\"$l\\",\\"uid_zeek\\":\\"$l\\"}" >> "$sortie"; done < "$frag"
: >> "$graphe"
"""


def _cycle(tmp, faux_py, cumul):
    env = dict(os.environ, LOGS_ZEEK=str(tmp), PY=str(faux_py), POL="x", PY_GLISSANT=sys.executable,
               ALERTES=str(cumul), GRAPHE=str(tmp / "graphe.jsonl"), PEUPLER="0")
    subprocess.run(["bash", "-c", ". scripts/lib_demo_pipeline.sh && traiter_fragment"],
                   cwd=RACINE, env=env, check=True)


def _preparer(tmp_path):
    faux = tmp_path / "faux_py.sh"
    faux.write_text(FAUX_PY)
    faux.chmod(faux.stat().st_mode | stat.S_IEXEC)
    return faux, tmp_path / "cumul.jsonl", tmp_path / "http.log"


def test_chaque_ligne_entre_une_seule_fois(tmp_path):
    faux, cumul, http = _preparer(tmp_path)
    with open(http, "w") as f:
        f.write("a\nb\n")
    _cycle(tmp_path, faux, cumul)
    with open(http, "a") as f:
        f.write("c\n")
    _cycle(tmp_path, faux, cumul)
    _cycle(tmp_path, faux, cumul)          # rien de nouveau : rien ne s'ajoute
    with open(http, "a") as f:
        f.write("d\ne\n")
    _cycle(tmp_path, faux, cumul)          # comme le passage final : le reste seulement
    lignes = cumul.read_text().splitlines()
    assert lignes == ['{"ligne":"%s","uid_zeek":"%s"}' % (x, x) for x in "abcde"]


def test_rotation_du_journal(tmp_path):
    faux, cumul, http = _preparer(tmp_path)
    http.write_text("a\nb\nc\n")
    _cycle(tmp_path, faux, cumul)
    http.write_text("x\n")                 # journal tourné (plus court) : on repart du début
    _cycle(tmp_path, faux, cumul)
    assert [l for l in cumul.read_text().splitlines()] == \
        ['{"ligne":"%s","uid_zeek":"%s"}' % (x, x) for x in "abcx"]
