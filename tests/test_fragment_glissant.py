"""
9B.2 : fenêtre glissante entre les fragments de la démo en direct.

Le second fragment doit REVOIR les lignes déjà lues des W dernières secondes
(pour qu'une rafale coupée par une frontière soit vue entière), sans reprendre
les lignes plus anciennes ; et une alerte recalculée sur ce recouvrement ne
doit entrer qu'UNE fois dans le journal (défaut de M6.7.1 à ne pas réintroduire).
"""

import json
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "scripts"))
import fragment_glissant as fg   # noqa: E402


def _ecrire(chemin, horodatages):
    with open(chemin, "w") as f:
        for i, t in enumerate(horodatages):
            f.write(json.dumps({"ts": t, "uid": f"C{i}"}) + "\n")


def test_recouvrement_et_oubli(tmp_path):
    http, etat, frag = tmp_path / "http.log", str(tmp_path / "etat.json"), str(tmp_path / "frag.log")
    _ecrire(http, [100.0, 150.0, 158.0])
    assert fg.decouper(str(http), etat, frag, 10.0) == 0
    _ecrire(http, [100.0, 150.0, 158.0, 160.0, 161.0])
    assert fg.decouper(str(http), etat, frag, 10.0) == 0
    uids = [json.loads(l)["uid"] for l in open(frag)]
    # 158 est dans les 10 s qui précèdent 161 (repris) ; 100 et 150 ne le sont pas.
    assert uids == ["C2", "C3", "C4"]
    assert fg.decouper(str(http), etat, frag, 10.0) == 1        # rien de nouveau


def test_alerte_recalculee_emise_une_fois(tmp_path):
    etat, sortie = str(tmp_path / "etat.json"), str(tmp_path / "journal.jsonl")
    a1 = {"type": "AUTH_ABSENTE", "uid_zeek": "C1", "timestamp": "t1"}
    a2 = {"type": "FREQUENCE_ANORMALE", "client_ip": "10.0.0.5", "timestamp": "t2"}
    frag = tmp_path / "frag.jsonl"
    frag.write_text(json.dumps(a1) + "\n")
    assert fg.filtrer(str(frag), etat, sortie) == 1
    frag.write_text(json.dumps(a1) + "\n" + json.dumps(a2) + "\n")   # a1 recalculée
    assert fg.filtrer(str(frag), etat, sortie) == 1
    assert [json.loads(l)["type"] for l in open(sortie)] == ["AUTH_ABSENTE", "FREQUENCE_ANORMALE"]
