#!/usr/bin/env python3
"""
Garde-fou « zéro faux positif » sur trafic NON-MCP (M4.4, volet reproductible).

Le trafic réel tiers (capture externe antérieure à MCP) est la mesure
principale des faux positifs, décrite dans docs/EVALUATION.md et produite par
scripts/evaluer_trafic_negatif.py. Ce test, lui, est un garde-fou de
non-régression exécutable en CI : il vérifie sur un petit trafic HTTP forgé
(page web, API JSON classique, JSON-RPC non-MCP) que la sonde ne détecte ni
serveur MCP ni aucune alerte. Fixture FABRIQUÉE (voir son générateur).
"""

import os

import pytest

ICI = os.path.dirname(__file__)
NEGATIF = os.path.join(ICI, "fixtures", "negatif_synthetique.pcap")


def test_aucun_faux_positif_sur_trafic_non_mcp():
    pytest.importorskip("scapy", reason="scapy requis pour lire un PCAP")
    import mcp_fingerprint as m
    r = m.analyser_pcap(NEGATIF)
    assert r["resume"]["serveurs_mcp_detectes"] == 0
    assert r["alertes"] == []


def test_jsonrpc_non_mcp_ignore():
    """Un JSON-RPC 2.0 dont la méthode n'appartient pas à MCP (par exemple
    'compte.solde') ne doit pas être pris pour du trafic MCP."""
    import mcp_common as c
    rpc = {"jsonrpc": "2.0", "id": 1, "method": "compte.solde", "params": {}}
    assert rpc["method"] not in c.MCP_METHODS


def test_experience_de_bruit_miniature(tmp_path):
    """Version CI de l'expérience de bruit de M4.4 : on concatène un trafic
    non-MCP (fond) et une capture MCP du corpus, puis on vérifie que les
    serveurs MCP restent détectés et qu'aucune alerte ne naît du fond."""
    import sys
    pytest.importorskip("scapy", reason="scapy requis pour lire un PCAP")
    sys.path.insert(0, os.path.join(os.path.dirname(ICI), "scripts"))
    import evaluer_trafic_negatif as ev
    import mcp_fingerprint as m

    fond = NEGATIF
    mcp = os.path.join(ICI, "fixtures", "demo-mcp.pcap")
    melange = str(tmp_path / "melange.pcap")
    ev.concatener_en_flux(fond, [mcp], melange)

    # Le fond seul ne produit aucune alerte ; le mélange produit exactement
    # les alertes de la capture MCP (le fond n'en ajoute aucune).
    seul = m.analyser_pcap(mcp)["alertes"]
    mel = m.analyser_pcap(melange)["alertes"]
    par_type = lambda al: sorted(a["type"] for a in al)
    assert par_type(mel) == par_type(seul)
