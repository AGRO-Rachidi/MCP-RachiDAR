#!/usr/bin/env python3
"""
Test de bout en bout de l'analyseur sur la fixture PCAP.

Ce test lit un vrai fichier PCAP, il nécessite donc scapy. S'il est absent
(environnement minimal), le test est ignoré proprement plutôt qu'en échec :
la logique de détection pure est déjà couverte sans scapy par les autres
tests. En intégration continue, scapy est installé via requirements.txt.
"""

import os
import pytest

pytest.importorskip("scapy", reason="scapy requis pour lire un PCAP")

import mcp_fingerprint as m  # noqa: E402

FIXTURE = os.path.join(os.path.dirname(__file__), "fixtures", "demo-mcp.pcap")


def test_analyse_fixture_demo():
    assert os.path.exists(FIXTURE), "fixture manquante : regénérer avec generer_pcap_demo.py"
    rapport = m.analyser_pcap(FIXTURE)
    r = rapport["resume"]
    assert r["serveurs_mcp_detectes"] == 1
    types = sorted(a["type"] for a in rapport["alertes"])
    assert types == ["AUTH_ABSENTE", "AUTH_ABSENTE", "AUTH_ABSENTE",
                      "INVENTAIRE_OUTILS_EXPOSE", "REBINDING_DNS"]
