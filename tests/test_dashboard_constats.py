"""Tableau de bord (M9.7) : il présente des CONSTATS, et un parcours OAuth
normal (401) n'y apparaît pas comme une alerte."""

import json
import os
import sys

RACINE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(RACINE, "dashboard"))


def test_api_constats(tmp_path, monkeypatch):
    import app as a
    base = {"serveur_port": 6400, "client_ip": "172.20.30.9",
            "timestamp": "2026-11-10T10:00:00+00:00", "methode": "tools/list"}
    evts = [
        {**base, "type": "AUTH_ABSENTE", "resultat": "REFUS_AUTH", "code_http": 401,
         "serveur_ip": "172.20.10.43", "severite": "BASSE"},               # parcours OAuth
        {**base, "type": "AUTH_ABSENTE", "resultat": "ACCEPTE", "code_http": 200,
         "serveur_ip": "172.20.10.41", "severite": "CRITIQUE"},
        {**base, "type": "INVENTAIRE_OUTILS_EXPOSE", "resultat": "ACCEPTE", "code_http": 200,
         "serveur_ip": "172.20.10.41", "severite": "CRITIQUE"},
    ]
    journal = tmp_path / "alertes.log"
    journal.write_text("\n".join(json.dumps(e) for e in evts) + "\n")
    monkeypatch.setattr(a, "LOG_ALERTES", journal)
    monkeypatch.setattr(a, "LOG_GRAPHE", tmp_path / "absent.log")
    monkeypatch.setattr(a, "neo4j_driver", lambda: None)
    # Journal de sécurité dans un dossier jetable : jamais dans logs/ du projet.
    monkeypatch.setattr(a, "JOURNAL_SECURITE", a.journal_securite.JournalSecurite(str(tmp_path / "securite.jsonl"), "cle-de-test"))
    c = a.app.test_client()
    # M10.2 : le tableau de bord exige une session ; rôle le plus faible (lecture).
    comptes = a.sec.Comptes(str(tmp_path / "comptes.json"))
    comptes.ajouter("test", "mot-de-passe-de-test", "lecteur")
    monkeypatch.setattr(a, "comptes", comptes)
    with c.session_transaction() as sess:
        sid = a.sec.enregistrer_session_de_test("test")
        sess.update(utilisateur="test", role="lecteur", marque=comptes.etat("test")[1], jeton_csrf="j", sid=sid)
    d = c.get("/api/constats").get_json()
    assert [k["probleme"] for k in d["constats"]] == ["ACCES_SANS_AUTH"]
    assert d["constats"][0]["cible"] == "172.20.10.41:6400" and d["evenements_bruts"] == 3
    inv = c.get("/api/constats?inventaire=1").get_json()["constats"]
    assert "SERVEUR_PROTEGE" in [k["probleme"] for k in inv]
    s = c.get("/api/stats").get_json()
    assert (s["constats"], s["alertes_critiques"], s["alertes_hautes"]) == (1, 0, 1)
