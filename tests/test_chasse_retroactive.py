#!/usr/bin/env python3
"""
Tests de la chasse rétroactive dans des journaux Zeek archivés (M3.3) et de
l'événement d'éphémérité SERVEUR_OBSERVE.

On reconstitue, dans un dossier temporaire, l'arborescence qu'écrit Zeek en
production (un dossier par jour, fichiers horaires compressés) à partir du
VRAI http.log du labo, réparti sur deux jours fictifs. Seuls les horodatages
sont décalés ; le contenu des lignes est celui produit par Zeek.
"""

import gzip
import json
import os

import zeek_parser as z
from mcp_common import evenement_serveur_observe

ICI = os.path.dirname(__file__)
HTTP_REEL = os.path.join(ICI, "fixtures", "zeek", "http.log")
JOUR = 86400


def _archives(tmp_path):
    lignes = [json.loads(l) for l in open(HTTP_REEL, encoding="utf-8") if l.strip()]
    t0 = min(l["ts"] for l in lignes)
    # Moitié des lignes le 2026-10-01, autre moitié le 2026-10-03.
    base1 = 1790812800.0   # 2026-10-01T00:00:00Z
    assert len(lignes) == 16
    for jour, (base, part) in {"2026-10-01": (base1, lignes[:8]),
                               "2026-10-03": (base1 + 2 * JOUR, lignes[8:])}.items():
        d = tmp_path / jour
        d.mkdir()
        with gzip.open(d / "http.10:00:00-11:00:00.log.gz", "wt", encoding="utf-8") as f:
            for l in part:
                l = dict(l, ts=base + 36000 + (l["ts"] - t0))
                f.write(json.dumps(l) + "\n")
    return tmp_path


def test_lecture_dossier_archive_gz(tmp_path):
    racine = _archives(tmp_path)
    assert len(z.trouver_journaux_http(str(racine))) == 2
    r = z.analyser_zeek_http(str(racine))
    assert r["fichiers_lus"] == 2
    assert r["enregistrements_retenus"] == 16
    assert r["serveurs_mcp_vus"] == 2


def test_plage_de_dates(tmp_path):
    racine = _archives(tmp_path)
    r = z.analyser_zeek_http(str(racine), depuis="2026-10-02", jusqua="2026-10-03")
    assert r["enregistrements_retenus"] == 8      # le jour du 01 est exclu
    r = z.analyser_zeek_http(str(racine), depuis="2026-10-01", jusqua="2026-10-01")
    assert r["enregistrements_retenus"] == 8      # borne de fin = journée entière
    r = z.analyser_zeek_http(str(racine), depuis="2026-10-04")
    assert r["enregistrements_retenus"] == 0


def test_evenements_observation(tmp_path):
    racine = _archives(tmp_path)
    graphe = tmp_path / "graphe.jsonl"
    z.analyser_zeek_http(str(racine), chemin_graphlog=str(graphe))
    evts = [json.loads(l) for l in open(graphe, encoding="utf-8")]
    assert {e["evenement"] for e in evts} == {"SERVEUR_OBSERVE"}
    assert sum(e["nb_requetes"] for e in evts) == 16
    # Une observation par serveur ET par fichier (fenêtre) : 2 serveurs, mais
    # les 8 premières lignes ne touchent que le premier serveur.
    assert len({e["fenetre"] for e in evts}) == len(evts)
    assert all(e["premiere_observation"] <= e["derniere_observation"] for e in evts)


def test_fenetre_stable_donc_peuplement_idempotent():
    a = evenement_serveur_observe("10.0.0.1", 6400, 100.0, 200.0, 3, "/x/http.log")
    b = evenement_serveur_observe("10.0.0.1", 6400, 100.0, 200.0, 3, "/autre/http.log")
    c = evenement_serveur_observe("10.0.0.1", 6400, 101.0, 200.0, 3, "/x/http.log")
    assert a["fenetre"] == b["fenetre"]     # même fichier (nom), même début
    assert a["fenetre"] != c["fenetre"]     # autre fenêtre
