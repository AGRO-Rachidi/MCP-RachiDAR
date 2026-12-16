"""
Tout par clic (2026-12-16) : dépôt de capture, politique, réglages, comptes, premier
lancement, décisions ; et les garde-fous du rapport humain (H2, H3, H6, H11 à H15, H21 à H25).
"""

import json
import os
import re
import sys
import time
from datetime import datetime, timedelta, timezone

import pytest

RACINE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path[:0] = [os.path.join(RACINE, "dashboard"), os.path.join(RACINE, "analyzer"), os.path.dirname(__file__)]

import decisions as dcs                                            # noqa: E402
import noms_suspects as ns                                          # noqa: E402
import verifier_politique as vp                                     # noqa: E402
from test_dashboard_securite import confirmer, connecter, tdb       # noqa: E402,F401

H = {"X-CSRF-Token": "jeton-de-test"}
DEMO = os.path.join(RACINE, "tests", "fixtures", "demo-mcp.pcap")


def constat(**k):
    return {"id": "c1", "probleme": "SERVEUR_NON_DECLARE", "libelle": "Serveur inconnu", "cible": "10.0.0.7:8080",
            "severite": "HAUTE", "outils_appeles": ["lire"], "identite": {"nom": "a"}, "categorie": "constat",
            "rattachement": "serveur", "derniere": "2026-12-01T10:00:00+00:00", "vulnerabilites": None, **k}


# --- Noms imités et politique désarmée ----------------------------------------------------

def test_h11_homoglyphe_reconnu_et_explique():
    piege = "lirе_capteur"                                     # « е » cyrillique
    assert ns.ressemble_a(piege, {"lire_capteur"}) == "lire_capteur"
    assert "U+0435" in ns.remarque(piege, "lire_capteur")
    assert ns.ressemble_a("lire_capteur", {"lire_capteur"}) is None
    assert ns.ressemble_a("ecrire_capteur", {"lire_capteur"}) is None
    assert ns.remarque("données_relevées") is None                  # accents : rien d'anormal
    assert ns.caracteres_inhabituels("прочитать") == []              # un seul alphabet : normal
    assert "U+202E" in ns.caracteres_inhabituels("outil<U+202E>x")


def test_h11_de_bout_en_bout_dans_la_politique_et_le_constat():
    import constats as cst
    from politique import Politique, alertes_politique_requete
    p = Politique({"serveurs": [{"nom": "s", "ip": "10.0.0.7", "port": 80, "outils_autorises": ["lire_capteur"]}]})
    a = alertes_politique_requete(p, ("10.0.0.7", 80), ("10.0.0.9", 5000), "tools/call",
                                  {"protocole_version": None, "epoque": None}, "lirе_capteur", (), "2026-12-01T10:00:00+00:00")
    assert a[0]["imite_outil"] == "lire_capteur"
    c = [x for x in cst.construire([dict(a[0], resultat="ACCEPTE")], base_vuln=None) if x["categorie"] == "constat"]
    assert any("ne l'ajoutez pas" in j for j in c[0]["justification"])


def test_h3_reglages_qui_desarment_une_regle():
    textes = " ".join(t for n, t in vp.verifier({
        "domaines_internes": ["com"], "frequence": {"seuil_appels": 100000}, "delais": {"cloture_constat_secondes": 1},
        "serveurs": [{"nom": "a", "ip": "10.0.0.1", "outils_autorises": ["lire", "lirе"]},
                     {"nom": "b", "ip": "10.0.0.1", "port": 80}]}) if n == "ATTENTION")
    for attendu in ("appartient au public", "éteint presque", "presque aussitôt", "caractères trompeurs",
                    "se ressemblent trop", "un autre serveur"):
        assert attendu in textes
    assert not [t for n, t in vp.verifier({"domaines_internes": [".atelier.local"]}) if n == "ATTENTION"]


# --- Décisions ---------------------------------------------------------------------------------

def test_h25_regles_des_decisions(tmp_path):
    d = dcs.Decisions(tmp_path / "d.json")
    ok = dict(genre="normal", auteur="alice", motif="projet_connu", responsable="bob")
    for mauvais in ({"motif": "n'importe"}, {"responsable": ""}, {"responsable": "ALICE"}, {"motif": "autre"}):
        with pytest.raises(dcs.DecisionRefusee):
            d.ajouter(constat(), **{**ok, **mauvais})
    for p in dcs.JAMAIS_NORMAL:
        with pytest.raises(dcs.DecisionRefusee):
            d.ajouter(constat(probleme=p), **ok)
    with pytest.raises(dcs.DecisionRefusee):
        d.ajouter(constat(vulnerabilites=[{"id": "MAL-2025-1"}]), **ok)
    assert d.lire() == []
    x = d.ajouter(constat(), **ok, jours=100000)
    assert x["etat"] == "proposee"                                    # HAUTE : quatre yeux
    assert (datetime.fromisoformat(x["expire"]) - datetime.now(timezone.utc)).days <= 90
    assert dcs.appliquer([constat()], d.lire())[0]["ecarte"] is False
    with pytest.raises(dcs.DecisionRefusee):
        d.valider(x["id"], "alice")
    d.valider(x["id"], "chef")
    assert dcs.appliquer([constat()], d.lire())[0]["ecarte"] is True
    assert oct(os.stat(tmp_path / "d.json").st_mode & 0o777) == "0o600"


@pytest.mark.parametrize("change", [{"severite": "CRITIQUE"}, {"outils_appeles": ["lire", "supprimer"]},
                                    {"identite": {"nom": "autre"}}])
def test_h25_un_accord_tombe_si_la_situation_change(tmp_path, change):
    d = dcs.Decisions(tmp_path / "d.json")
    d.ajouter(constat(), "normal", "alice", "projet_connu", responsable="bob", seul=True)
    assert dcs.appliquer([constat()], d.lire())[0]["ecarte"] is True
    c = dcs.appliquer([constat(**change)], d.lire())[0]
    assert c["ecarte"] is False and c["decision"]["perimee"]


def test_h25_expiration_reouverture_et_pause(tmp_path):
    d = dcs.Decisions(tmp_path / "d.json")
    d.ajouter(constat(), "normal", "alice", "projet_connu", responsable="alice", seul=True, jours=60)
    plus_tard = datetime.now(timezone.utc) + timedelta(days=8)        # seul et HAUTE : 7 jours au plus
    assert dcs.appliquer([constat()], d.lire(), plus_tard)[0]["ecarte"] is False
    d.ajouter(constat(), "regle", "alice", None, "jeton exigé depuis ce matin")
    assert dcs.appliquer([constat()], d.lire())[0]["ecarte"] is True
    revu = constat(derniere="2026-12-02T10:00:00+00:00")
    assert "réglé" in dcs.appliquer([revu], d.lire())[0]["decision"]["perimee"]
    for i in range(3):
        d.ajouter(constat(id=f"x{i}"), "regle", "alice", None, "corrigé et vérifié")
    with pytest.raises(dcs.DecisionRefusee, match="pause"):
        d.ajouter(constat(id="y"), "regle", "alice", None, "corrigé et vérifié")


def test_h25_dans_la_page(tdb, monkeypatch):                       # noqa: F811
    monkeypatch.setattr(tdb, "lire_constats", lambda: tdb.dcs.appliquer([constat()], tdb.decisions.lire()))
    c = tdb.app.test_client()
    connecter(c, "lecteur")
    corps = {"constat": "c1", "genre": "normal", "motif": "projet_connu", "responsable": "bob"}
    assert c.post("/api/decisions", json=corps, headers=H).status_code == 403
    connecter(c, "analyste")
    r = c.post("/api/decisions", json=corps, headers=H).get_json()
    assert r["succes"] and r["etat"] == "proposee"
    ident = tdb.decisions.lire()[0]["id"]
    assert c.post("/api/decisions/valider", json={"id": ident}, headers=H).status_code == 403
    connecter(c, "administrateur")                                     # même compte « t » : c'est l'auteur
    assert c.post("/api/decisions/valider", json={"id": ident}, headers=H).status_code == 400
    assert c.get("/api/constats").get_json()["total"] == 1
    tdb.decisions.valider(ident, "chef")
    assert c.get("/api/constats").get_json()["total"] == 0
    assert c.get("/api/constats?severite=ACCEPTES").get_json()["total"] == 1
    assert c.post("/api/decisions/annuler", json={"id": ident}, headers=H).get_json()["succes"]
    assert c.get("/api/constats").get_json()["total"] == 1


# --- Liste tronquée, inondation, pseudonymes -----------------------------------------------------

def test_h13_la_troncature_et_l_inondation_se_voient(tdb, monkeypatch):   # noqa: F811
    monkeypatch.setattr(tdb, "lire_constats", lambda: [
        constat(id=str(i), cible=f"10.0.0.7:{i}", ecarte=False) for i in range(250)])
    c = tdb.app.test_client()
    connecter(c)
    d = c.get("/api/constats").get_json()
    assert len(d["constats"]) == 200 and d["total"] == 250
    assert d["inondations"] == [{"machine": "10.0.0.7", "serveurs": 250}]
    assert len(c.get("/api/constats?tout=1").get_json()["constats"]) == 250


def test_h15_un_lecteur_ne_voit_pas_l_adresse_des_postes(tdb, monkeypatch):   # noqa: F811
    e = {"type": "AUTH_ABSENTE", "severite": "HAUTE", "timestamp": "2026-12-01 10:02:03", "client_ip": "10.0.0.9",
         "client_port": 5, "serveur_ip": "10.0.0.7", "serveur_port": 80, "methode": "tools/list", "resultat": "ACCEPTE",
         "detail": "poste 10.0.0.9 puis fe80::1 vers 10.0.0.7:80"}
    monkeypatch.setattr(tdb, "lire_alertes", lambda: [dict(e)])
    monkeypatch.setattr(tdb, "lire_graphe", lambda: [])
    c = tdb.app.test_client()
    connecter(c, "lecteur")
    for url in ("/api/alertes", "/api/constats", "/api/alertes_agregees"):
        t = c.get(url).get_data(as_text=True)
        assert "10.0.0.9" not in t and "fe80::1" not in t and "10.0.0.7" in t and "poste-" in t, url
    assert "2026-12-01 10:02:03" in c.get("/api/alertes").get_data(as_text=True)
    connecter(c, "analyste")
    assert "10.0.0.9" in c.get("/api/alertes").get_data(as_text=True)


# --- Politique et réglages par formulaire ----------------------------------------------------------

SERVEUR = {"nom": "capteurs", "ip": "10.0.0.15", "port": "8443", "responsable": "bob", "outils_autorises": "lire\nlister"}


def test_politique_par_formulaire(tdb, tmp_path):                  # noqa: F811
    c = tdb.app.test_client()
    connecter(c, "analyste")
    assert c.post("/api/politique/serveur", json=SERVEUR, headers=H).status_code == 403
    connecter(c, "administrateur")
    assert c.post("/api/politique/serveur", json=SERVEUR, headers=H).get_json()["confirmation"] is True
    assert confirmer(c).status_code == 200
    for faux in ({"ip": "10.0.0.999"}, {"port": "99999"}, {"nom": ""}, {"responsable": ""}, {"ip": ""},
                 {"sorties_autorisees": "partout"}):
        assert c.post("/api/politique/serveur", json={**SERVEUR, **faux}, headers=H).status_code == 400, faux
    assert not (tmp_path / "politique.yml").exists()
    assert c.post("/api/politique/serveur", json=SERVEUR, headers=H).get_json()["succes"]
    from politique import Politique
    p = Politique.charger(str(tmp_path / "politique.yml"))
    assert p.entree_pour("10.0.0.15", 8443)["outils_autorises"] == {"lire", "lister"}
    # Nom piégé : reste du TEXTE, jamais une structure YAML.
    r = c.post("/api/politique/serveur", json={**SERVEUR, "ip": "10.0.0.16", "nom": "x\nserveurs: []\n&a *a !!python/object"}, headers=H)
    assert r.get_json()["succes"] and len(Politique.charger(str(tmp_path / "politique.yml")).serveurs) == 2
    assert len(os.listdir(tmp_path / "historique")) == 1             # ancienne version gardée
    # Deux personnes modifient en même temps : pas d'écrasement silencieux.
    assert c.post("/api/politique/retirer", json={"rang": 0, "nom": "autre"}, headers=H).status_code == 400
    assert c.post("/api/politique/retirer", json={"rang": 0, "nom": "capteurs"}, headers=H).get_json()["succes"]
    assert "politique_modifiee" in open(tmp_path / "securite.jsonl", encoding="utf-8").read()


def test_reglages_conseil_changement_retablir(tdb):                # noqa: F811
    c = tdb.app.test_client()
    connecter(c, "administrateur")
    confirmer(c)
    regl = c.get("/api/politique").get_json()["reglages"]
    assert not any(r["modifie"] for r in regl)
    n = next(r["numero"] for r in regl if "nombre d'appels" in r["titre"])
    r = c.post("/api/politique/reglage", json={"numero": n, "valeur": "5000"}, headers=H).get_json()
    assert r["succes"] and "éteint presque" in r["attentions"][0]
    assert c.post("/api/politique/reglage", json={"numero": n, "valeur": "beaucoup"}, headers=H).status_code == 400
    assert c.get("/api/politique").get_json()["reglages"][n]["modifie"]
    c.post("/api/politique/reglage", json={"numero": n, "retablir": True}, headers=H)
    assert not c.get("/api/politique").get_json()["reglages"][n]["modifie"]


# --- Comptes par clic ---------------------------------------------------------------------------------

def test_comptes_par_clic(tdb):                                    # noqa: F811
    c = tdb.app.test_client()
    connecter(c, "analyste")
    assert c.get("/api/comptes").status_code == 403
    connecter(c, "administrateur")
    confirmer(c)

    def agir(action, **k):
        return c.post(f"/api/comptes/{action}", json=k, headers=H)
    assert agir("creer", nom="../x", role="lecteur").status_code == 400
    assert agir("creer", nom="LECTEUR1", role="lecteur").status_code == 400     # déjà pris
    code = agir("creer", nom="awa", role="analyste").get_json()["code"]
    assert "hash" not in c.get("/api/comptes").get_data(as_text=True)
    nouveau = tdb.comptes.recuperer("awa", code, "un-mot-de-passe-a-elle", "127.0.0.1")
    assert nouveau and tdb.comptes.verifier("awa", "un-mot-de-passe-a-elle", "127.0.0.1") == "analyste"
    assert tdb.comptes.recuperer("awa", code, "encore-un-mot-de-passe", "127.0.0.1") is None   # servi une fois
    assert agir("reinitialiser", nom="awa").get_json()["code"]
    assert tdb.comptes.verifier("awa", "un-mot-de-passe-a-elle", "127.0.0.1") is None
    for action in ("supprimer", "reinitialiser", "role"):
        assert agir(action, nom="t", role="lecteur").status_code == 400, action      # pas soi-même
    assert agir("role", nom="awa", role="dieu").status_code == 400
    assert agir("role", nom="awa", role="lecteur").get_json()["succes"]
    assert agir("supprimer", nom="awa").get_json()["succes"] and tdb.comptes.etat("awa") is None


# --- Premier lancement ------------------------------------------------------------------------------------

def test_premier_lancement_dans_la_page(tdb, tmp_path, monkeypatch):   # noqa: F811
    monkeypatch.setattr(tdb, "comptes", tdb.sec.Comptes(str(tmp_path / "vide.json")))
    monkeypatch.setitem(tdb.app.extensions["cle_accueil"], "cle", "bonne-cle")
    monkeypatch.setitem(tdb.app.extensions["cle_accueil"], "fin", time.monotonic() + 60)
    # Installation neuve : le dossier des journaux n'existe pas encore. Le 2026-12-16, la page
    # plantait alors APRÈS avoir créé le compte, sans montrer le code de secours.
    monkeypatch.setitem(tdb.app.extensions["lieux"], "logs", tmp_path / "pas" / "encore")
    c = tdb.app.test_client()
    assert c.get("/connexion").headers["Location"] == "/bienvenue"
    assert c.get("/bienvenue").status_code == 403                       # sans la clé de l'icône
    c.get("/bienvenue?cle=mauvaise")
    assert c.get("/bienvenue").status_code == 403
    assert c.get("/bienvenue?cle=bonne-cle").headers["Location"] == "/bienvenue"     # la clé quitte l'adresse
    assert c.get("/bienvenue", environ_base={"REMOTE_ADDR": "10.0.0.9"}).status_code == 403
    jeton = re.search(r'name="jeton_csrf" value="([^"]+)"', c.get("/bienvenue").get_data(as_text=True)).group(1)
    form = {"jeton_csrf": jeton, "nom": "agro", "mot_de_passe": "quatre mots sans lien", "confirmation": "quatre mots sans lien",
            "usage": "serveur"}
    for faux in ({"confirmation": "x"}, {"mot_de_passe": "court", "confirmation": "court"}, {"nom": "a b"}, {"jeton_csrf": "x"}):
        assert c.post("/bienvenue", data={**form, **faux}).status_code == 400, faux
    page = c.post("/bienvenue", data=form).get_data(as_text=True)
    assert re.search(r"[A-Z2-9]{5}(-[A-Z2-9]{5}){3}", page)                # code de secours montré
    assert c.get("/api/accueil").get_json()["usage"] == "serveur"          # déjà connecté
    c2 = tdb.app.test_client()
    assert c2.get("/bienvenue?cle=bonne-cle").headers["Location"] == "/connexion"    # une seule fois


# --- Dépôt d'une capture --------------------------------------------------------------------------------------

def attendre(c):
    for _ in range(240):
        e = c.get("/api/analyse").get_json()
        if not e["en_cours"]:
            return e
        time.sleep(0.25)
    raise AssertionError("analyse trop longue")


def test_depot_refuse_ce_qui_n_est_pas_une_capture(tdb, tmp_path, monkeypatch):   # noqa: F811
    c = tdb.app.test_client()
    connecter(c, "lecteur")
    assert c.post("/api/analyse", data=b"\xd4\xc3\xb2\xa1", headers=H).status_code == 403
    connecter(c, "analyste")
    assert c.post("/api/analyse", data=b"\xd4\xc3\xb2\xa1").status_code == 403           # sans jeton CSRF
    for corps in (b"", b"MZ\x90\x00", b"#!/bin/sh\nrm"):
        assert c.post("/api/analyse", data=corps, headers=H).status_code == 400
    monkeypatch.setattr(tdb.gestion, "DEPOT_MAX", 100)
    assert c.post("/api/analyse", data=b"\xd4\xc3\xb2\xa1" + b"x" * 500, headers=H).status_code == 400
    assert c.get("/api/analyse").get_json()["en_cours"] is False                           # place libérée
    assert os.listdir(tmp_path / "depots") == []
    assert c.post("/api/confirmer", data=b"x" * 70000, headers=H).status_code in (400, 403, 413)   # ailleurs : 64 Ko


def test_depot_commande_et_nom(tdb, tmp_path, monkeypatch):        # noqa: F811
    vus = []
    travail = tdb.app.extensions["travail_analyse"]
    monkeypatch.setattr(travail, "lancer", lambda cmd, racine, a_effacer=None: vus.append((cmd, a_effacer)))
    c = tdb.app.test_client()
    connecter(c, "analyste")
    contenu = open(DEMO, "rb").read()
    assert c.post("/api/analyse?nom=../../--x;rm%20-rf.pcap", data=contenu, headers=H).get_json()["succes"]
    cmd, copie = vus[0]
    assert cmd[-1] == "x_rm -rf.pcap" and cmd[3] == copie and os.path.dirname(copie) == str(tmp_path / "depots")
    assert open(copie, "rb").read() == contenu and oct(os.stat(copie).st_mode & 0o777) == "0o600"
    assert c.post("/api/analyse", data=contenu, headers=H).status_code == 409                # une seule à la fois
    travail.liberer(True, "")


def test_le_programme_d_analyse_est_bride_et_nettoie(tdb, tmp_path):   # noqa: F811
    travail = tdb.gestion.Travail()
    f = tmp_path / "copie.pcap"
    f.write_bytes(b"x")
    travail.reserver("x")
    travail._executer([sys.executable, "-c", "x = bytearray(3 * 1024 ** 3)"], str(tmp_path), str(f))
    assert travail.etat()["succes"] is False and not f.exists()


# --- Ligne de commande : origine, accord, conservation ------------------------------------------------------------

@pytest.fixture()
def cli(tmp_path, monkeypatch):
    from importlib.machinery import SourceFileLoader
    from importlib.util import module_from_spec, spec_from_loader
    monkeypatch.setenv("MCP_RACHIDAR_SANS_ENV", "1")
    monkeypatch.setenv("MCP_RACHIDAR_JOURNAL_SECURITE", str(tmp_path / "securite.jsonl"))
    ch = SourceFileLoader("cli_rachidar", os.path.join(RACINE, "mcp-rachidar"))
    m = module_from_spec(spec_from_loader("cli_rachidar", ch))
    ch.exec_module(m)
    for nom, v in {"LOGS": "", "ALERTES": "a.log", "GRAPHE": "g.log", "ORIGINE": "origine.json",
                   "ACCORD": "accord.json", "MA_POLITIQUE": "pol.yml"}.items():
        monkeypatch.setattr(m, nom, str(tmp_path / v) if v else str(tmp_path))
    return m


def test_h2_h22_origine_et_changements_de_politique(cli, tmp_path):
    pol = tmp_path / "pol.yml"
    pol.write_text("serveurs:\n  - {nom: a, ip: 10.0.0.1, port: 80}\n", encoding="utf-8")
    cli.noter_origine("analyse", "/x/un.pcap", str(pol))
    assert cli.lire_origine()["changements"] == []                      # première fois : rien à comparer
    pol.write_text("domaines_internes: [com]\nserveurs:\n  - {nom: a, ip: 10.0.0.1, port: 80}\n"
                   "  - {nom: fantome, ip: 10.0.0.2, port: 80}\n", encoding="utf-8")
    cli.noter_origine("analyse", "/x/deux.pcap", str(pol))
    o = cli.lire_origine()
    assert any("fantome" in x for x in o["changements"]) and o["attentions"] and o["fichier"] == "deux.pcap"
    assert "fantome" in open(tmp_path / "securite.jsonl", encoding="utf-8").read()


def test_une_capture_abimee_ne_perd_pas_les_resultats(cli, tmp_path):
    (tmp_path / "a.log").write_text('{"type": "X"}\n', encoding="utf-8")
    faux = tmp_path / "faux.pcap"
    faux.write_bytes(b"ceci n'est pas une capture")
    import argparse
    assert cli.cmd_analyser(argparse.Namespace(fichier=str(faux), politique=None, ajouter=False, nom=None)) == 1
    assert (tmp_path / "a.log").read_text(encoding="utf-8") == '{"type": "X"}\n'
    assert not [f for f in os.listdir(tmp_path) if f.endswith(".en-cours")]


def test_h23_accord_et_conservation(cli, tmp_path, monkeypatch):
    assert cli.accord_donne("eth0") is False                              # pas de terminal, pas d'accord
    assert cli.accord_donne("eth0", deja=True) and cli.accord_donne("eth0")
    assert not cli.accord_donne("wlan0")                                   # une autre carte : on redemande
    for nom in ("2020-01-01_10h00m00s", "pas-une-date", datetime.now().strftime("%Y-%m-%d_%Hh%Mm%Ss")):
        os.makedirs(tmp_path / "archives" / nom)
    assert [os.path.basename(x) for x in cli.archives_perimees(90)] == ["2020-01-01_10h00m00s"]
    import argparse
    assert cli.cmd_purger(argparse.Namespace(jours=None)) == 0               # sans réponse : rien n'est effacé
    assert (tmp_path / "archives" / "2020-01-01_10h00m00s").exists()
    (tmp_path / "pol.yml").write_text("conservation: {archives_jours: 12}\n", encoding="utf-8")
    assert cli.jours_de_conservation() == 12


def test_h21_bandeau_de_demonstration(tdb, tmp_path, monkeypatch):     # noqa: F811
    monkeypatch.setattr(tdb, "DOSSIER_LOGS", tmp_path)
    monkeypatch.setattr(tdb, "DOSSIER_DEMO", tmp_path / "demo")
    os.makedirs(tmp_path / "demo")
    (tmp_path / "demo" / "mcp-rachidar.log").write_text(json.dumps({"type": "DEMO"}) + "\n", encoding="utf-8")
    (tmp_path / "origine.json").write_text('{"source": "analyse", "fichier": "vrai.pcap"}', encoding="utf-8")
    c = tdb.app.test_client()
    connecter(c)
    assert c.get("/api/origine").get_json()["fichier"] == "vrai.pcap"
    c.post("/api/vue", json={"vue": "demo"}, headers=H)
    assert c.get("/api/origine").get_json()["source"] == "demonstration"
    assert [a["type"] for a in c.get("/api/alertes").get_json()["alertes"]] == ["DEMO"]
    c.post("/api/vue", json={"vue": "reelle"}, headers=H)
    assert c.get("/api/origine").get_json()["source"] == "analyse"


def test_h6_h19_actions_sur_les_serveurs(tdb):                     # noqa: F811
    c = tdb.app.test_client()
    connecter(c, "administrateur")
    cible = {"ip": "127.0.0.1", "port": 6300}
    assert c.post("/api/soar/isoler", json={**cible, "motif": "essai du labo"}, headers=H).get_json()["confirmation"]
    confirmer(c)
    assert c.post("/api/soar/isoler", json=cible, headers=H).status_code == 400            # sans raison


def test_h4_le_bandeau_dit_combien_d_echanges_sont_ecartes(tmp_path, monkeypatch):
    import app as tableau
    g = tmp_path / "g.log"
    g.write_text('{"evenement":"ECHANGES_ECARTES","nombre":7,"adresses":["10.0.0.9"]}\n'
                 '{"evenement":"ECHANGES_ECARTES","nombre":"x","adresses":3}\n')
    (tmp_path / "origine.json").write_text('{"source":"analyse","fichier":"a.pcap","attentions":null}')
    monkeypatch.setattr(tableau, "LOG_GRAPHE", g)
    monkeypatch.setattr(tableau, "DOSSIER_LOGS", tmp_path)
    o = tableau.lire_origine()
    assert len(o["attentions"]) == 1 and o["attentions"][0].startswith("7 échange") and "10.0.0.9" in o["attentions"][0]
    g.write_text("")
    assert not tableau.lire_origine()["attentions"]
