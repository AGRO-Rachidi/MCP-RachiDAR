#!/usr/bin/env python3
"""Tests de l'agrégation des alertes (M6.7.2)."""

import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.dirname(__file__)), "analyzer"))
import agregation as ag


def _a(ts, typ="AUTH_ABSENTE", ip="10.0.0.1", port=8080, sev="HAUTE"):
    return {"timestamp": ts, "type": typ, "serveur_ip": ip, "serveur_port": port,
            "severite": sev}


def test_regroupe_meme_serveur_type_fenetre():
    alertes = [
        _a("2026-11-02T10:00:00+00:00"),
        _a("2026-11-02T10:00:30+00:00"),  # même fenêtre de 60 s
        _a("2026-11-02T10:00:59+00:00"),
    ]
    g = ag.agreger(alertes, fenetre_s=60)
    assert len(g) == 1
    assert g[0]["compte"] == 3
    assert g[0]["premiere_occurrence"] == "2026-11-02T10:00:00+00:00"
    assert g[0]["derniere_occurrence"] == "2026-11-02T10:00:59+00:00"


def test_fenetres_distinctes_ne_se_melangent_pas():
    alertes = [_a("2026-11-02T10:00:10+00:00"), _a("2026-11-02T10:01:10+00:00")]
    assert len(ag.agreger(alertes, fenetre_s=60)) == 2
    # Fenêtre plus large : regroupées.
    assert len(ag.agreger(alertes, fenetre_s=300)) == 1


def test_serveurs_et_types_distincts_separes():
    alertes = [
        _a("2026-11-02T10:00:00+00:00", typ="AUTH_ABSENTE"),
        _a("2026-11-02T10:00:05+00:00", typ="REBINDING_DNS"),
        _a("2026-11-02T10:00:05+00:00", ip="10.0.0.2"),
    ]
    assert len(ag.agreger(alertes, fenetre_s=60)) == 3


def test_severite_la_plus_grave_retenue():
    alertes = [_a("2026-11-02T10:00:00+00:00", sev="BASSE"),
               _a("2026-11-02T10:00:10+00:00", sev="CRITIQUE"),
               _a("2026-11-02T10:00:20+00:00", sev="MOYENNE")]
    g = ag.agreger(alertes, fenetre_s=60)
    assert g[0]["severite"] == "CRITIQUE" and g[0]["compte"] == 3


def test_reduit_le_nombre_sur_du_volume():
    # 100 alertes identiques dans la même fenêtre -> 1 groupe de compte 100.
    alertes = [_a(f"2026-11-02T10:00:{i:02d}+00:00") for i in range(60)]
    g = ag.agreger(alertes, fenetre_s=60)
    assert len(g) == 1 and g[0]["compte"] == 60
