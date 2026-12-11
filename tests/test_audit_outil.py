"""Audit du 2026-12-10 : constats 6, 11, 12, 14 et 16 (sécurité de l'outil lui-même)."""

import os
import socket
import stat
import threading
import time
from types import SimpleNamespace

import pytest

import mcp_common as mc
import osquery_parser as oq
import rachidar_live as sl
import sonde_active as sa


# --- Constat 6 : surveillance en direct --------------------------------------------

def _args(tmp_path, **k):
    return SimpleNamespace(**{"outdir": str(tmp_path / "capture"), "iface": "lo", "rotate": 30,
                              "filter": "tcp", "sans_sudo": False, "dry_run": True, **k})


def test_audit6_seul_tcpdump_a_des_droits(tmp_path):
    cmd = sl.construire_commande_tcpdump(_args(tmp_path))
    assert cmd[:2] == ["sudo", "tcpdump"] and "-Z" in cmd
    assert "-z" not in cmd                         # plus aucun script exécuté par tcpdump


def test_audit6_essai_a_blanc_n_ecrit_rien(tmp_path, capsys):
    assert sl.executer_lancement(_args(tmp_path)) == 0
    assert not (tmp_path / "capture").exists()


def test_audit6_refuse_de_tourner_en_root(tmp_path, monkeypatch):
    monkeypatch.setattr(sl.os, "geteuid", lambda: 0)
    assert sl.executer_lancement(_args(tmp_path, dry_run=False)) == 2


def test_audit6_dossier_prive(tmp_path):
    bon = tmp_path / "capture"
    sl.preparer_dossier(str(bon))
    assert stat.S_IMODE(os.lstat(bon).st_mode) == 0o700
    (tmp_path / "lien").symlink_to(bon)
    ouvert = tmp_path / "ouvert"
    ouvert.mkdir()
    ouvert.chmod(0o777)
    for mauvais in (tmp_path / "lien", ouvert):
        with pytest.raises(SystemExit):
            sl.preparer_dossier(str(mauvais))


# --- Constat 11 : sonde active ------------------------------------------------------

def _garde(**k):
    return sa.Garde({"actif": True, "plages_autorisees": ["127.0.0.0/8"],
                     "intervalle_min_secondes": 0, "delai_secondes": 0.4, **k})


@pytest.mark.parametrize("nom", ["a" * 300 + ".example", "x..y", "a\r\nX: y"])
def test_audit11_nom_piege_n_arrete_pas_la_tournee(nom):
    cibles = [{"ip": "127.0.0.1", "port": 9, "tls": tls, "hote": nom} for tls in (True, False)]
    r = sa.executer(_garde(), sa.Journal(None), {}, cibles)
    assert len(r) == 2


def test_audit11_serveur_qui_goutte_est_coupe():
    """Un octet toutes les 0,1 s : sous le délai de lecture, donc sans fin avant."""
    s = socket.create_server(("127.0.0.1", 0))

    def goutte():
        c, _ = s.accept()
        try:
            c.sendall(b"HTTP/1.1 200 OK\r\n")
            for _ in range(200):
                c.sendall(b"X")
                time.sleep(0.1)
        except OSError:
            pass
    threading.Thread(target=goutte, daemon=True).start()
    debut = time.monotonic()
    r = sa.requete(_garde(), sa.Journal(None), {"ip": "127.0.0.1", "port": s.getsockname()[1]},
                   "POST", "/mcp", {"method": "x"})
    assert "erreur" in r and time.monotonic() - debut < 5


# --- Constat 12 : inventaire des postes ------------------------------------------------

def test_audit12_utilisateur_absent_n_arrete_pas_l_inventaire(tmp_path, monkeypatch, capsys):
    f = tmp_path / "r.log"
    f.write_text('{"name":"mcp_configs","hostIdentifier":"p","snapshot":[{"path":"/x/.mcp.json","username":null}]}\n')
    monkeypatch.setattr("sys.argv", ["osquery_parser.py", str(f)])
    oq.main()
    assert "/x/.mcp.json" in capsys.readouterr().out


def test_audit12_adresse_revendiquee_par_deux_postes(capsys):
    res = {("honnete", "mcp_poste_adresses"): [{"address": "10.0.0.5"}],
           ("menteur", "mcp_poste_adresses"): [{"address": "10.0.0.5"}],
           ("honnete", "mcp_configs"): [{"path": "/a"}], ("menteur", "mcp_configs"): [{"path": "/b"}]}
    evts = oq.evenements(res)
    assert all(e["poste_ip"] is None and e["adresses_contestees"] == ["10.0.0.5"] for e in evts)
    assert "à vérifier" in capsys.readouterr().err


# --- Constat 14 : données -----------------------------------------------------------------

@pytest.mark.parametrize("commande", [
    "mcp-server postgresql://admin:HUNTER2@base/x", "mysql-mcp -p HUNTER2",
    "curl-mcp -H 'Authorization: Bearer HUNTER2'", "x --api-key HUNTER2", "x --token=HUNTER2"])
def test_audit14_secrets_masques(commande):
    assert "HUNTER2" not in oq.expurger(commande)


def test_audit14_journaux_prives(tmp_path):
    ancien = os.umask(0o022)
    try:
        f = tmp_path / "j.log"
        mc.ecrire_jsonl({"a": 1}, str(f))
    finally:
        os.umask(ancien)
    assert stat.S_IMODE(f.stat().st_mode) == 0o600


# --- Constat 16 : déploiement ----------------------------------------------------------------

def test_audit16_zeek_ne_monte_pas_tout_le_depot():
    racine = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    assert '-v "$PWD:/data' not in open(os.path.join(racine, "scripts", "demo_continue.sh")).read()


# --- Constat 7 : clés JSON échappées, côté sonde PCAP (Zeek : docs/JOURNAL.md) --------------

def test_audit7_cles_echappees_lues_par_la_sonde_pcap():
    import sys
    sys.path.insert(0, os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "scripts"))
    from generer_pcap_cles_echappees import CAS
    lues = {p: mc.extraire_json_rpc(c)["method"] for p, c in CAS.items()}
    assert lues == {41001: "tools/list", 41002: "tools/list", 41003: "tools/call",
                    41004: "ping", 41005: "tools/list"}
