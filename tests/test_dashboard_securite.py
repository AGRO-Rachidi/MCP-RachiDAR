"""
M10.2 : sécurité du tableau de bord. Chaque protection posée a son test ; les
essais de l'auto-pentest (M10.6) les rejouent contre le vrai serveur.
"""

import os
import re
import sys
import time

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
    # Décisions, politique et résultats dans un dossier jetable : jamais ceux de l'utilisateur.
    monkeypatch.setattr(a, "decisions", a.dcs.Decisions(tmp_path / "decisions.json"))
    # (on change le CONTENU du dictionnaire : le remplacer ne suffit pas, les routes gardent le
    # premier. Vécu le 2026-12-16 : des tests ont écrit dans le vrai dossier policy/.)
    monkeypatch.setitem(a.app.extensions["lieux"], "logs", tmp_path)
    monkeypatch.setitem(a.app.extensions["lieux"], "politique", tmp_path / "politique.yml")
    # Journal de sécurité dans un dossier jetable : jamais dans logs/ du projet.
    monkeypatch.setattr(a, "JOURNAL_SECURITE", a.journal_securite.JournalSecurite(str(tmp_path / "securite.jsonl"), "cle-de-test"))
    a.app.config["TESTING"] = True
    return a


def confirmer(c, mdp="mot-de-passe-de-test"):
    """Retape le mot de passe, comme la fenêtre de confirmation de la page."""
    return c.post("/api/confirmer", json={"mot_de_passe": mdp}, headers={"X-CSRF-Token": "jeton-de-test"})


def connecter(c, role="analyste"):
    import app as a
    a.comptes.ajouter("t", "mot-de-passe-de-test", role)
    with c.session_transaction() as s:
        sid = a.sec.enregistrer_session_de_test("t")
        s.update(utilisateur="t", role=role, marque=a.comptes.etat("t")[1], jeton_csrf="jeton-de-test", sid=sid)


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
    h["Host"] = "localhost:5000"
    assert c.post("/api/soar/surveiller", json=corps,
                  headers={**h, "Origin": "http://localhost:5000"}).status_code == 503
    # Pentest W11 : une page servie sur un AUTRE port ou en un autre schéma est refusée.
    for autre, attendu in (("http://localhost:8080", 403), ("https://localhost:5000", 403),
                           ("http://127.0.0.1:5000", 503)):
        code = c.post("/api/soar/surveiller", json=corps, headers={**h, "Origin": autre}).status_code
        assert code == attendu, autre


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
    confirmer(c)
    assert "'=HYPERLINK(1)" in c.get("/api/export/alertes.csv?motif=rapport").get_data(as_text=True)


# --- Pentest du 2026-12-15 (mesures/m11/pentest/rapport_web.md) -----------------------

def test_w1_w2_les_adresses_locales_ne_bloquent_ni_ne_contournent(tdb):
    """W1 : un collègue qui se trompe ne bloque plus l'administrateur ; W2 : changer
    d'adresse dans 127.0.0.0/8 ne remet plus le compteur à zéro."""
    c = tdb.comptes
    for _ in range(25):                                   # 25 échecs sur un AUTRE compte
        c.verifier("lecteur1", "faux", "127.0.0.1")
    assert c.verifier("analyste1", "mot-de-passe-solide-1", "127.0.0.1") == "analyste"
    for i in range(6):                                    # 6 échecs, 6 adresses locales
        c.verifier("lecteur1", "faux", f"127.0.{i}.9")
    assert c.attente(("compte", "lecteur1")) > 0
    assert c.verifier("lecteur1", "mot-de-passe-solide-2", "127.9.9.9") is None   # toujours freiné
    assert c.verifier("lecteur1", "mot-de-passe-solide-2", "::1") is None


def test_w1_ralentissement_progressif_puis_deblocage(tdb, monkeypatch):
    c = tdb.comptes
    horloge = [1000.0]
    monkeypatch.setattr(tdb.sec.time, "time", lambda: horloge[0])
    for _ in range(5):
        c.verifier("lecteur1", "faux", "127.0.0.1")
    premiere = c.attente(("compte", "lecteur1"))
    c.verifier("lecteur1", "faux", "127.0.0.1")          # refusé sans vérifier (en attente)
    horloge[0] += premiere + 0.1
    c.verifier("lecteur1", "faux", "127.0.0.1")          # nouvel échec : attente doublée
    assert c.attente(("compte", "lecteur1")) == 2 * premiere
    horloge[0] += tdb.sec.VERROU_SECONDES + 1
    assert c.verifier("lecteur1", "mot-de-passe-solide-2", "127.0.0.1") == "lecteur"


def test_w3_essais_simultanes_bornes(tdb):
    import threading
    c = tdb.comptes
    verifies = []
    vrai = tdb.sec.check_password_hash

    def compte_les_verifications(h, m):
        verifies.append(1)
        return vrai(h, m)
    tdb.sec.check_password_hash = compte_les_verifications
    try:
        fils = [threading.Thread(target=c.verifier, args=("lecteur1", f"faux{i}", "127.0.0.1"))
                for i in range(12)]
        for f in fils:
            f.start()
        for f in fils:
            f.join()
    finally:
        tdb.sec.check_password_hash = vrai
    assert len(verifies) <= tdb.sec.ECHECS_MAX


def test_w4_deconnexion_revoque_une_copie_du_cookie(tdb):
    c = tdb.app.test_client()
    connecter(c)
    with c.session_transaction() as s:
        copie = dict(s)
    h = {"X-CSRF-Token": "jeton-de-test"}
    assert c.post("/deconnexion", data={"jeton_csrf": "jeton-de-test"}).status_code == 302
    autre = tdb.app.test_client()
    with autre.session_transaction() as s:
        s.update(copie)                                   # le cookie volé avant la déconnexion
    assert autre.post("/api/soar/surveiller", json={"ip": "127.0.0.1", "port": 6300},
                      headers=h).status_code == 401


def test_w4_inactivite_et_duree_maximale(tdb, monkeypatch):
    c = tdb.app.test_client()
    connecter(c)
    assert c.get("/api/constats").status_code == 200
    vrai = tdb.sec.time.time
    monkeypatch.setattr(tdb.sec.time, "time", lambda: vrai() + tdb.sec.SESSION_INACTIVITE + 5)
    assert c.get("/api/constats").status_code == 401
    with c.session_transaction() as s:
        assert "utilisateur" not in s


def test_w7_journal_de_securite_scelle(tdb, tmp_path):
    c = tdb.app.test_client()
    page = c.get("/connexion").get_data(as_text=True)
    jeton = re.search(r'name="jeton_csrf" value="([^"]+)"', page).group(1)
    c.post("/connexion", data={"jeton_csrf": jeton, "nom": "analyste1", "mot_de_passe": "faux"})
    c.post("/connexion", data={"jeton_csrf": jeton, "nom": "analyste1", "mot_de_passe": "mot-de-passe-solide-1"})
    chemin = str(tmp_path / "securite.jsonl")
    lignes = open(chemin, encoding="utf-8").read().splitlines()
    assert ['"connexion_refusee"' in lignes[0], '"connexion_reussie"' in lignes[1]] == [True, True]
    assert "mot-de-passe" not in "".join(lignes)          # aucun mot de passe, même faux
    assert tdb.journal_securite.verifier(chemin, "cle-de-test") == (2, None)
    falsifie = lignes[0].replace("connexion_refusee", "connexion_reussie")
    open(chemin, "w", encoding="utf-8").write(falsifie + "\n" + lignes[1] + "\n")
    assert tdb.journal_securite.verifier(chemin, "cle-de-test") == (0, 1)
    open(chemin, "w", encoding="utf-8").write(lignes[1] + "\n")      # ligne supprimée
    assert tdb.journal_securite.verifier(chemin, "cle-de-test") == (0, 1)


def test_h15_export_reserve_aux_analystes_et_trace(tdb, tmp_path):
    c = tdb.app.test_client()
    connecter(c, role="lecteur")
    assert c.get("/api/export/alertes.csv").status_code == 403
    c2 = tdb.app.test_client()
    connecter(c2, role="analyste")
    assert c2.get("/api/export/alertes.csv?motif=rapport").status_code == 403       # mot de passe à retaper
    assert confirmer(c2, "pas-le-bon-mot-de-passe").status_code == 403
    assert c2.get("/api/export/alertes.csv?motif=rapport").status_code == 403
    assert confirmer(c2).status_code == 200
    assert c2.get("/api/export/alertes.csv").status_code == 400                     # sans raison
    assert c2.get("/api/export/alertes.csv?motif=rapport").status_code == 200
    journal = open(tmp_path / "securite.jsonl", encoding="utf-8").read()
    assert '"export_csv"' in journal and '"motif": "rapport"' in journal


@pytest.mark.parametrize("valeur", ["=1+1", " =1+1", " =1+1", "＝1+1", "+cmd", "-2", "@x", "\t=1"])
def test_w15_formules_neutralisees(tdb, valeur):
    assert tdb._cellule_sure(valeur).startswith("'")


def test_w5_port_de_la_base_tenu_par_un_autre_compte(monkeypatch):
    """Le mot de passe de la base n'est jamais envoyé à un port tenu par un autre compte."""
    import app as a
    import ports_locaux
    appels = []
    monkeypatch.setattr(ports_locaux, "uids_a_l_ecoute", lambda port: {4242})
    monkeypatch.setattr(a, "_base_joignable", lambda uri, delai=0.5: True)
    monkeypatch.setattr(a, "NEO4J_PASSWORD", "secret")
    monkeypatch.setattr(a, "NEO4J_URI", "bolt://localhost:7687")
    import neo4j
    monkeypatch.setattr(neo4j.GraphDatabase, "driver", lambda *x, **k: appels.append(x))
    assert a.neo4j_driver() is None and appels == []


# --- Connexion vue par un VRAI navigateur (défaut signalé par AGRO le 2026-12-16) ----------

PAGE = {"Accept": "text/html,application/xhtml+xml", "Host": "localhost:5000"}


def origine_du_navigateur(politique, origine):
    """Ce qu'un navigateur met dans Origin pour un formulaire POST vers SA propre origine
    (norme Fetch, « append a request Origin header ») : « null » si la politique de la page
    est no-referrer. C'est ce qui bloquait toute connexion, et que les tests ignoraient."""
    return "null" if politique == "no-referrer" else origine


def ouvrir_formulaire(c, chemin="/connexion"):
    r = c.get(chemin, headers=PAGE, base_url="http://localhost:5000")
    jeton = re.search(r'name="jeton_csrf" value="([^"]+)"', r.get_data(as_text=True)).group(1)
    return jeton, {**PAGE, "Origin": origine_du_navigateur(r.headers["Referrer-Policy"],
                                                           "http://localhost:5000")}


def envoyer(c, chemin, entetes, **champs):
    return c.post(chemin, data=champs, headers=entetes, base_url="http://localhost:5000")


def test_un_navigateur_peut_se_connecter(tdb):
    c = tdb.app.test_client()
    jeton, entetes = ouvrir_formulaire(c)
    r = envoyer(c, "/connexion", entetes, jeton_csrf=jeton, nom="analyste1",
                mot_de_passe="mot-de-passe-solide-1")
    assert r.status_code == 302 and r.headers["Location"] == "/"


def test_erreur_en_rouge_sous_le_champ_et_sans_indice(tdb):
    textes = []
    for nom in ("analyste1", "n-existe-pas"):
        c = tdb.app.test_client()
        jeton, entetes = ouvrir_formulaire(c)
        r = envoyer(c, "/connexion", entetes, jeton_csrf=jeton, nom=nom, mot_de_passe="faux-faux-faux")
        page = r.get_data(as_text=True)
        assert r.status_code == 401 and r.mimetype == "text/html"
        textes.append(re.search(r'class="erreur"[^>]*>([^<]+)<', page).group(1))
        assert page.index('id="mdp"') < page.index('class="erreur"') < page.index('type="submit"')
        assert "Mot de passe oublié" in page and f'value="{nom}"' in page
    assert textes[0] == textes[1]              # compte existant ou non : même message


def test_refus_lisible_par_une_personne(tdb):
    """Origine étrangère : toujours refusée, mais par une page, jamais par du JSON brut."""
    c = tdb.app.test_client()
    jeton, entetes = ouvrir_formulaire(c)
    for origine in ("null", "http://evil.example"):
        r = envoyer(c, "/connexion", {**entetes, "Origin": origine}, jeton_csrf=jeton,
                    nom="analyste1", mot_de_passe="mot-de-passe-solide-1")
        assert r.status_code == 403 and r.mimetype == "text/html"
        assert "Revenir à l'accueil" in r.get_data(as_text=True)
    assert c.post("/api/soar/surveiller", headers={**entetes, "Origin": "null"}, json={},
                  base_url="http://localhost:5000").mimetype == "application/json"


def test_code_de_secours_change_le_mot_de_passe_une_seule_fois(tdb):
    code = tdb.comptes.ajouter("awa", "ancien-mot-de-passe", "analyste")
    assert code.replace("-", "") not in open(tdb.comptes.chemin, encoding="utf-8").read()   # haché
    marque = tdb.comptes.etat("awa")[1]
    c = tdb.app.test_client()
    jeton, entetes = ouvrir_formulaire(c, "/mot-de-passe-oublie")
    champs = dict(jeton_csrf=jeton, nom="awa", mot_de_passe="nouveau-mot-de-passe",
                  confirmation="nouveau-mot-de-passe")
    r = envoyer(c, "/mot-de-passe-oublie", entetes, code=code.lower().replace("-", " "), **champs)
    page = r.get_data(as_text=True)
    nouveau = re.search(r'code-secours">([^<]+)<', page).group(1)
    assert r.status_code == 200 and nouveau != code
    assert tdb.comptes.etat("awa") != ("analyste", marque)            # sessions ouvertes coupées
    assert tdb.comptes.etat("awa")[0] == "analyste"                   # le rôle ne change pas
    assert tdb.comptes.verifier("awa", "nouveau-mot-de-passe", "127.0.0.1") == "analyste"
    r = envoyer(c, "/mot-de-passe-oublie", entetes, code=code, **champs)
    assert r.status_code == 401                                       # l'ancien code est mort


def test_code_de_secours_aucun_indice_et_essais_ralentis(tdb):
    import json
    d = json.load(open(tdb.comptes.chemin, encoding="utf-8"))
    d["lecteur1"].pop("secours")                                      # compte d'avant cette version
    tdb.comptes._ecrire(d)
    textes = set()
    c = tdb.app.test_client()
    jeton, entetes = ouvrir_formulaire(c, "/mot-de-passe-oublie")
    champs = dict(jeton_csrf=jeton, mot_de_passe="un-mot-de-passe-long", confirmation="un-mot-de-passe-long")
    for nom, code in (("analyste1", "AAAAA"), ("inconnu", "AAAAA"), ("lecteur1", ""), ("lecteur1", "0" * 64)):
        r = envoyer(c, "/mot-de-passe-oublie", entetes, nom=nom, code=code, **champs)
        assert r.status_code == 401
        textes.add(re.search(r'class="erreur"[^>]*>([^<]+)<', r.get_data(as_text=True)).group(1))
    assert len(textes) == 1
    for _ in range(6):
        r = envoyer(c, "/mot-de-passe-oublie", entetes, nom="analyste1", code="BBBBB", **champs)
    assert "Trop d&#39;essais" in r.get_data(as_text=True)
    # Harceler le code de secours ne bloque pas la connexion normale.
    assert tdb.comptes.verifier("analyste1", "mot-de-passe-solide-1", "127.0.0.1") == "analyste"


@pytest.fixture()
def ecran(tdb, monkeypatch):
    """Écran simulé : les codes vont dans une liste, AUCUNE fenêtre ne s'ouvre."""
    vus = []
    monkeypatch.setenv("MCP_RACHIDAR_BUREAU", "oui")
    monkeypatch.setattr(tdb.shutil, "which", lambda _x: "/usr/bin/zenity")
    monkeypatch.setattr(tdb, "montrer_code", vus.append)
    monkeypatch.setattr(tdb, "codes_ecran", tdb.sec.CodeEcran())
    monkeypatch.setattr(tdb.sec, "identite_confirmee", lambda: True)   # jamais de vraie fenêtre système
    return vus


def patienter(condition):
    for _ in range(100):
        if condition():
            return True
        time.sleep(0.02)
    return False


def test_sans_le_mot_de_passe_de_l_ordinateur_pas_de_code(tdb, ecran, monkeypatch):
    """Remarque d'AGRO : un passant devant un écran resté ouvert prenait le compte."""
    code = []
    vrai = tdb.codes_ecran.nouveau
    monkeypatch.setattr(tdb.codes_ecran, "nouveau", lambda: code.append(vrai()) or code[-1])
    fini = []
    monkeypatch.setattr(tdb.sec, "identite_confirmee", lambda: fini.append(1) and False)
    c = tdb.app.test_client()
    jeton, entetes = ouvrir_formulaire(c, "/mot-de-passe-oublie")
    envoyer(c, "/mot-de-passe-oublie/code", entetes, jeton_csrf=jeton)
    assert patienter(lambda: fini and tdb.codes_ecran._code is None)
    assert ecran == []
    # Même en devinant le bon code, il ne vaut rien.
    r = envoyer(c, "/mot-de-passe-oublie", entetes, nom="analyste1", code=code[0], jeton_csrf=jeton, etape="code",
                mot_de_passe="nouveau-mot-de-passe", confirmation="nouveau-mot-de-passe")
    assert r.status_code == 401


@pytest.mark.parametrize("code_retour,attendu", [(0, True), (126, False), (127, False)])
def test_identite_confirmee_ne_croit_que_le_systeme(tdb, monkeypatch, code_retour, attendu):
    import types
    vues = []
    monkeypatch.setattr(tdb.sec.shutil, "which", lambda x: "/usr/bin/" + x)
    monkeypatch.setattr(tdb.sec.subprocess, "run",
                        lambda cmd, **_k: vues.append(cmd) or types.SimpleNamespace(returncode=code_retour))
    assert tdb.sec.identite_confirmee() is attendu and vues == [["pkexec", "/usr/bin/true"]]
    monkeypatch.setattr(tdb.sec.shutil, "which", lambda _x: None)
    assert tdb.sec.identite_confirmee() is False                 # programme absent : refus, pas passe-droit


def test_mot_de_passe_oublie_tout_dans_la_page(tdb, ecran):
    """Lien sur la page de connexion -> code à l'écran -> nouveau mot de passe -> connexion."""
    c = tdb.app.test_client()
    assert 'href="/mot-de-passe-oublie"' in c.get("/connexion", headers=PAGE).get_data(as_text=True)
    jeton, entetes = ouvrir_formulaire(c, "/mot-de-passe-oublie")
    page = envoyer(c, "/mot-de-passe-oublie/code", entetes, jeton_csrf=jeton).get_data(as_text=True)
    assert patienter(lambda: ecran)
    assert len(ecran) == 1 and re.fullmatch(r"[0-9]{6}", ecran[0]) and ecran[0] not in page
    champs = dict(jeton_csrf=jeton, etape="code", mot_de_passe="nouveau-mot-de-passe",
                  confirmation="nouveau-mot-de-passe")
    # Une faute dans le nom ne gaspille pas le code.
    assert envoyer(c, "/mot-de-passe-oublie", entetes, nom="analyste", code=ecran[0], **champs).status_code == 401
    r = envoyer(c, "/mot-de-passe-oublie", entetes, nom="analyste1",
                code=ecran[0][:3] + " " + ecran[0][3:], **champs)
    assert r.status_code == 200 and "code-secours" in r.get_data(as_text=True)
    assert tdb.comptes.verifier("analyste1", "nouveau-mot-de-passe", "127.0.0.1") == "analyste"
    # Usage unique.
    assert envoyer(c, "/mot-de-passe-oublie", entetes, nom="analyste1", code=ecran[0], **champs).status_code == 401


def test_code_ecran_cinq_essais_duree_et_pause(tdb, monkeypatch):
    horloge = [1000.0]
    monkeypatch.setattr(tdb.sec.time, "monotonic", lambda: horloge[0])
    c = tdb.sec.CodeEcran()
    code = c.nouveau()
    assert not c.verifier(code)                                  # pas encore montré : sans valeur
    c.activer()
    assert c.nouveau() is None                                   # pas de pluie de fenêtres
    faux = "000000" if code != "000000" else "111111"
    assert not any(c.verifier(faux) for _ in range(5))
    assert not c.verifier(code)                                  # mort après 5 essais
    horloge[0] += 31
    code = c.nouveau()
    c.activer()
    horloge[0] += 301
    assert not c.verifier(code)                                  # périmé


def test_code_ecran_refuse_hors_du_bureau(tdb, ecran, monkeypatch):
    c = tdb.app.test_client()
    jeton, entetes = ouvrir_formulaire(c, "/mot-de-passe-oublie")
    c.post("/mot-de-passe-oublie/code", data={"jeton_csrf": jeton}, headers=entetes,
           base_url="http://localhost:5000", environ_overrides={"REMOTE_ADDR": "10.0.0.8"})
    envoyer(c, "/mot-de-passe-oublie/code", entetes, jeton_csrf="faux")
    monkeypatch.delenv("MCP_RACHIDAR_BUREAU")
    envoyer(c, "/mot-de-passe-oublie/code", entetes, jeton_csrf=jeton)
    assert ecran == []                                           # aucune fenêtre ouverte
