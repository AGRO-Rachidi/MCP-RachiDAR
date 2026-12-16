"""Surveillance en direct lancée par la page : état partagé, droits, refus."""
import json
import os
import signal
import subprocess
import sys
import time

import pytest
from test_dashboard_securite import confirmer, connecter, tdb  # noqa: F401
from test_gestion import H, cli  # noqa: F401

import surveillance as sv


def faux_reseau(tmp_path):
    for n, sous in (("eth0", ["device"]), ("wlan0", ["device", "wireless"]), ("lo", []), ("veth12", []),
                    ("docker0", ["bridge"])):
        for x in [""] + sous:
            os.makedirs(tmp_path / "net" / n / x, exist_ok=True)
    (tmp_path / "net" / "wlan0" / "carrier").write_text("1\n")
    (tmp_path / "net" / "eth0" / "carrier").write_text("0\n")
    return str(tmp_path / "net")


def test_cartes_utiles_d_abord_et_en_clair(tmp_path):
    c = sv.cartes(faux_reseau(tmp_path))
    assert [x["nom"] for x in c] == ["wlan0", "lo", "docker0", "eth0"]
    assert c[0]["titre"] == "Wi-Fi" and "non branché" in c[-1]["titre"]
    assert sv.cartes(str(tmp_path / "absent")) == []


@pytest.mark.parametrize("contenu", ["", "[]", '{"pid": 1, "debut": 0, "interface": "x"}',
                                     '{"pid": "x", "debut": 0, "interface": "x"}', '{"pid": -1}'])
def test_etat_abime_ou_etranger_jamais_actif(tmp_path, contenu):
    (tmp_path / "surveillance.json").write_text(contenu)
    assert not sv.etat(tmp_path)["active"] and not sv.arreter(tmp_path)


def test_n_arrete_jamais_un_autre_programme(tmp_path):
    p = subprocess.Popen(["sleep", "30"], start_new_session=True)
    try:
        (tmp_path / "surveillance.json").write_text(json.dumps({"pid": p.pid, "debut": 0, "interface": "lo"}))
        assert not sv.arreter(tmp_path)
        time.sleep(0.2)
        assert p.poll() is None
    finally:
        p.kill()
        p.wait()


def test_arret_comme_ctrl_c(tmp_path):
    faux = tmp_path / "mcp-rachidar"
    faux.write_text("import time\ntime.sleep(30)\n")
    p = subprocess.Popen([sys.executable, str(faux), "surveiller", "lo"], start_new_session=True,
                         stderr=subprocess.DEVNULL)
    (tmp_path / "surveillance.json").write_text(json.dumps({"pid": p.pid, "debut": time.time(), "interface": "lo"}))
    for _ in range(40):                      # le temps que le nouveau programme soit en place
        if sv.etat(tmp_path)["active"]:
            break
        time.sleep(0.05)
    time.sleep(0.5)
    assert sv.arreter(tmp_path)
    assert p.wait(5) in (-signal.SIGINT, 130, 1)
    assert not sv.etat(tmp_path)["active"]


@pytest.fixture
def page(tdb, monkeypatch, tmp_path):                      # noqa: F811
    """Page d'un administrateur, avec un faux lancement qui retient la commande."""
    import gestion
    commandes = []

    class Faux:
        def __init__(self, cmd, **_k):
            commandes.append(cmd)

        def poll(self):
            return None if sv.etat(tmp_path)["active"] else 1

        def wait(self):
            return 0
    monkeypatch.setattr(gestion.subprocess, "Popen", Faux)
    monkeypatch.setattr(gestion.surveillance, "cartes", lambda: [{"nom": "eth0", "titre": "Câble réseau"}])
    monkeypatch.setattr(gestion.shutil, "which", lambda _x: "/usr/bin/x")
    c = tdb.app.test_client()
    connecter(c, "administrateur")
    return c, commandes, monkeypatch


OUI = {"carte": "eth0", "accord": "oui", "informes": "oui", "duree": "oui"}


def test_pas_d_ecran_pas_de_lancement(page):
    c, commandes, _m = page                                # MCP_RACHIDAR_BUREAU absent
    confirmer(c)
    r = c.post("/api/surveillance/demarrer", json=OUI, headers=H)
    assert r.status_code == 400 and "icône" in r.get_json()["message"] and not commandes


def test_lancement_controle(page, tmp_path):
    c, commandes, m = page
    m.setenv("MCP_RACHIDAR_BUREAU", "oui")
    assert c.post("/api/surveillance/demarrer", json=OUI, headers=H).get_json()["confirmation"]   # mot de passe
    confirmer(c)
    for mauvais in ({"carte": "eth0; rm -rf /"}, {"carte": "--politique"}, {"accord": "non"}, {"duree": None}):
        assert c.post("/api/surveillance/demarrer", json={**OUI, **mauvais}, headers=H).status_code == 400
    assert not commandes
    c.post("/api/surveillance/demarrer", json=OUI, headers=H)
    assert commandes[0][2:] == ["surveiller", "eth0", "--pkexec", "--j-ai-l-accord"]
    (tmp_path / "accord_surveillance.json").write_text('{"eth0": "2026-12-16"}')
    c.post("/api/surveillance/demarrer", json={"carte": "eth0"}, headers=H)                       # déjà répondu
    assert commandes[1][2:] == ["surveiller", "eth0", "--pkexec"]


@pytest.mark.parametrize("role", ["lecteur", "analyste"])
def test_seul_un_administrateur(tdb, role):                # noqa: F811
    c = tdb.app.test_client()
    connecter(c, role)
    confirmer(c)
    for a in ("demarrer", "arreter"):
        assert c.post(f"/api/surveillance/{a}", json=OUI, headers=H).status_code == 403


def test_pas_de_melange_avec_un_fichier(cli, tmp_path, monkeypatch, capsys):     # noqa: F811
    import argparse
    monkeypatch.setattr(sv, "etat", lambda *_a: {"active": True, "interface": "eth0"})
    f = tmp_path / "x.pcap"
    f.write_bytes(b"")
    assert cli.cmd_analyser(argparse.Namespace(fichier=str(f), politique=None, nom=None, ajouter=False)) == 1
