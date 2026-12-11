"""
M10.2 : sécurité du tableau de bord. Chaque protection posée a son test ; les
essais de l'auto-pentest (M10.6) les rejouent contre le vrai serveur.
"""

import os
import re
import sys

import pytest

RACINE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path[:0] = [os.path.join(RACINE, "dashboard"), os.path.join(RACINE, "analyzer")]


@pytest.fixture()
def tdb(tmp_path, monkeypatch):
    import app as a
    comptes = a.sec.Comptes(str(tmp_path / "comptes.json"))
    comptes.ajouter("analyste1", "mot-de-passe-solide-1", "analyste")
    comptes.ajouter("lecteur1", "mot-de-passe-solide-2", "lecteur")
    monkeypatch.setattr(a, "comptes", comptes)
    monkeypatch.setattr(a, "neo4j_driver", lambda: None)
    a.app.config["TESTING"] = True
    return a


def connecter(c, role="analyste"):
    import app as a
    a.comptes.ajouter("t", "mot-de-passe-de-test", role)
    with c.session_transaction() as s:
        s.update(utilisateur="t", role=role, marque=a.comptes.etat("t")[1], jeton_csrf="jeton-de-test")


def test_sans_session_api_401_et_page_redirigee(tdb):
    c = tdb.app.test_client()
    assert c.get("/api/constats").status_code == 401
    assert c.get("/api/inventaire").status_code == 401
    assert c.post("/api/soar/surveiller", json={"ip": "127.0.0.1", "port": 6300}).status_code == 401
    r = c.get("/")
    assert r.status_code == 302 and r.headers["Location"].endswith("/connexion")


def test_host_inconnu_refuse_contre_le_rebinding(tdb):
    c = tdb.app.test_client()
    connecter(c)
    assert c.get("/api/constats", headers={"Host": "evil.attacker.example:5000"}).status_code == 421
    assert c.get("/connexion", headers={"Host": "evil.attacker.example"}).status_code == 421


def test_connexion_verrouillage_et_session_neuve(tdb):
    c = tdb.app.test_client()
    page = c.get("/connexion").get_data(as_text=True)
    jeton = re.search(r'name="jeton_csrf" value="([^"]+)"', page).group(1)
    assert c.post("/connexion", data={"jeton_csrf": "faux", "nom": "analyste1",
                                      "mot_de_passe": "mot-de-passe-solide-1"}).status_code == 401
    r = c.post("/connexion", data={"jeton_csrf": jeton, "nom": "analyste1",
                                   "mot_de_passe": "mot-de-passe-solide-1"})
    assert r.status_code == 302
    with c.session_transaction() as s:
        assert s["role"] == "analyste" and s["jeton_csrf"] != jeton   # session renouvelée
    c2 = tdb.app.test_client()
    j2 = re.search(r'value="([^"]+)"', c2.get("/connexion").get_data(as_text=True)).group(1)
    for _ in range(5):
        c2.post("/connexion", data={"jeton_csrf": j2, "nom": "lecteur1", "mot_de_passe": "faux-faux-faux"})
    r = c2.post("/connexion", data={"jeton_csrf": j2, "nom": "lecteur1", "mot_de_passe": "mot-de-passe-solide-2"})
    assert r.status_code == 401                                         # verrouillé malgré le bon mot de passe


def test_csrf_obligatoire_pour_une_action(tdb):
    c = tdb.app.test_client()
    connecter(c)
    corps = {"ip": "127.0.0.1", "port": 6300}
    assert c.post("/api/soar/surveiller", json=corps).status_code == 403
    assert c.post("/api/soar/surveiller", json=corps, headers={"X-CSRF-Token": "autre"}).status_code == 403
    assert c.post("/api/soar/surveiller", json=corps,
                  headers={"X-CSRF-Token": "jeton-de-test"}).status_code == 503   # Neo4j absent : CSRF passé


def test_roles(tdb):
    c = tdb.app.test_client()
    connecter(c, "lecteur")
    h = {"X-CSRF-Token": "jeton-de-test"}
    assert c.post("/api/soar/surveiller", json={"ip": "127.0.0.1", "port": 6300}, headers=h).status_code == 403
    connecter(c, "analyste")
    assert c.post("/api/soar/isoler", json={"ip": "127.0.0.1", "port": 6300}, headers=h).status_code == 403


def test_entree_invalide_400(tdb):
    c = tdb.app.test_client()
    connecter(c)
    h = {"X-CSRF-Token": "jeton-de-test"}
    for corps in ({"ip": "127.0.0.1", "port": "abc"}, {"ip": "pas-une-ip", "port": 80},
                  {"ip": "127.0.0.1", "port": 70000}, {"ip": "127.0.0.1", "port": "stdio:x"}):
        assert c.post("/api/soar/surveiller", json=corps, headers=h).status_code == 400


def test_entetes_de_securite(tdb):
    c = tdb.app.test_client()
    h = c.get("/connexion").headers
    assert "script-src 'self'" in h["Content-Security-Policy"]
    assert "frame-ancestors 'none'" in h["Content-Security-Policy"]
    assert h["X-Frame-Options"] == "DENY" and h["X-Content-Type-Options"] == "nosniff"


def test_page_sans_script_en_ligne_ni_tiers():
    page = open(os.path.join(RACINE, "dashboard", "templates", "index.html"), encoding="utf-8").read()
    js = open(os.path.join(RACINE, "dashboard", "static", "app.js"), encoding="utf-8").read()
    # Un VRAI attribut de gestionnaire (« onclick= »), pas le mot dans un commentaire.
    assert "<script>" not in page and not re.search(r"\bon[a-z]+\s*=", page) and "cdnjs" not in page
    assert not re.search(r"\bonclick\s*=", js)       # cause du XSS T6 supprimée
    assert not re.search(r"<script[^>]+src=\"https?://", page)


def test_intermediaire_docker_liste_fermee():
    import intermediaire_docker as inter

    class Faux:
        arretes = []

        class containers:
            @staticmethod
            def get(n):
                class C:
                    def stop(self, timeout):
                        Faux.arretes.append(n)
                return C()
    liste = {"sentinel-target-dnsrebind-vuln"}
    assert inter.traiter({"action": "arreter", "conteneur": "sentinel-neo4j"}, liste, Faux)["succes"] is False
    assert inter.traiter({"action": "executer", "commande": "id"}, liste, Faux)["succes"] is False
    assert inter.traiter("pas un objet", liste, Faux)["succes"] is False
    assert inter.traiter({"action": "arreter", "conteneur": "sentinel-target-dnsrebind-vuln"}, liste, Faux)["succes"]
    assert Faux.arretes == ["sentinel-target-dnsrebind-vuln"]


def test_tableau_de_bord_n_importe_plus_docker():
    source = open(os.path.join(RACINE, "dashboard", "app.py"), encoding="utf-8").read()
    assert not re.search(r"^\s*import docker|^\s*from docker", source, re.M)


# --- Audit du 2026-12-10 : constats 10 et 15 ------------------------------------------

def test_audit10_jeton_csrf_vide_refuse(tdb):
    """Sans session, « "" == "" » ouvrait le formulaire de connexion à une page tierce."""
    c = tdb.app.test_client()
    bons = {"nom": "analyste1", "mot_de_passe": "mot-de-passe-solide-1"}
    for jeton in ("", "é"):
        assert c.post("/connexion", data={**bons, "jeton_csrf": jeton}).status_code == 401
    assert c.post("/connexion", data=bons).status_code == 401
    assert tdb.comptes.echecs == {}              # aucun échec compté : pas de verrouillage à distance


def test_audit10_un_collegue_ne_verrouille_pas_les_autres(tdb):
    for _ in range(6):
        tdb.comptes.verifier("lecteur1", "faux", "127.0.0.1")
    assert tdb.comptes.verifier("lecteur1", "mot-de-passe-solide-2", "127.0.0.1") is None
    assert tdb.comptes.verifier("analyste1", "mot-de-passe-solide-1", "127.0.0.1") == "analyste"


def test_audit10_essais_sur_beaucoup_de_comptes_verrouilles(tdb):
    for i in range(20):
        tdb.comptes._echec(("adresse", "10.0.0.9"))
    assert tdb.comptes.verifier("analyste1", "mot-de-passe-solide-1", "10.0.0.9") is None


def test_audit10_origine_etrangere_refusee(tdb):
    c = tdb.app.test_client()
    connecter(c)
    h = {"X-CSRF-Token": "jeton-de-test"}
    corps = {"ip": "127.0.0.1", "port": 6300}
    assert c.post("/api/soar/surveiller", json=corps,
                  headers={**h, "Origin": "https://evil.example"}).status_code == 403
    assert c.post("/api/soar/surveiller", json=corps,
                  headers={**h, "Origin": "http://127.0.0.1:5000"}).status_code == 503


def test_audit15_session_revoquee_tout_de_suite(tdb):
    c = tdb.app.test_client()
    connecter(c)
    assert c.get("/api/constats").status_code == 200
    tdb.comptes.ajouter("t", "un-autre-mot-de-passe", "analyste")     # mot de passe changé
    assert c.get("/api/constats").status_code == 401
    connecter(c)
    tdb.comptes.supprimer("t")                                        # compte supprimé
    assert c.get("/api/constats").status_code == 401


def test_audit15_fenetre_nulle_ou_negative(tdb):
    c = tdb.app.test_client()
    connecter(c)
    for f in ("0", "-5", "abc", "9" * 30):
        assert c.get(f"/api/alertes_agregees?fenetre={f}").status_code == 200


def test_export_csv_sans_formule(tdb, monkeypatch):
    monkeypatch.setattr(tdb, "lire_alertes", lambda: [{"type": "X", "methode": "=HYPERLINK(1)"}])
    c = tdb.app.test_client()
    connecter(c)
    assert "'=HYPERLINK(1)" in c.get("/api/export/alertes.csv").get_data(as_text=True)
