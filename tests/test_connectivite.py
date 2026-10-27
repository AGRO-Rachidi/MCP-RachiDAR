#!/usr/bin/env python3
"""
Tests de M4.9 : connectivité sortante non déclarée d'un serveur MCP.

Cas réel : dans la capture pinot, le serveur mcp-pinot (172.20.0.3:8080)
ouvre des connexions sortantes vers fake-pinot (172.20.0.2:9000). Déclaré
dans la politique : pas d'alerte ; non déclaré : alerte.
"""

import os

import pytest

import mcp_common as c
import zeek_parser as z
from politique import Politique

ICI = os.path.dirname(__file__)
PINOT = os.path.join(ICI, "fixtures", "pinot.pcap")
PINOT_ZEEK = os.path.join(ICI, "fixtures", "zeek", "pinot", "http.log")

DECLAREE = Politique({"serveurs": [{"nom": "pinot", "ip": "172.20.0.3",
    "port": 8080, "sorties_autorisees": [{"ip": "172.20.0.2", "port": 9000}]}]})
NON_DECLAREE = Politique({"serveurs": [{"nom": "pinot", "ip": "172.20.0.3",
    "port": 8080}]})


def _sortantes(alertes):
    return [(a["serveur_ip"], a["destination_ip"], str(a["destination_port"]))
            for a in alertes if a["type"] == "CONNECTIVITE_SORTANTE_NON_DECLAREE"]


def test_politique_sortie_autorisee():
    assert DECLAREE.sortie_autorisee("172.20.0.3", "172.20.0.2", 9000)
    assert not DECLAREE.sortie_autorisee("172.20.0.3", "8.8.8.8", 53)
    # Un serveur non déclaré n'a aucune sortie autorisée.
    assert not NON_DECLAREE.sortie_autorisee("172.20.0.3", "172.20.0.2", 9000)


def test_correlation_pure():
    flux = [("172.20.0.3", "172.20.0.2", 9000),   # serveur MCP -> backend
            ("172.20.0.4", "172.20.0.3", 8080)]   # client -> serveur (pas sortant)
    a = c.alertes_connectivite_sortante(flux, {"172.20.0.3"}, NON_DECLAREE)
    assert _sortantes(a) == [("172.20.0.3", "172.20.0.2", "9000")]
    # Sans politique : aucune alerte de gouvernance.
    assert c.alertes_connectivite_sortante(flux, {"172.20.0.3"}, None) == []


@pytest.mark.parametrize("pol,attendu", [(DECLAREE, 0), (NON_DECLAREE, 1)])
def test_pcap_pinot(pol, attendu):
    pytest.importorskip("scapy", reason="scapy requis pour lire un PCAP")
    import mcp_fingerprint as m
    r = m.analyser_pcap(PINOT, politique=pol)
    assert len(_sortantes(r["alertes"])) == attendu
    if attendu:
        assert _sortantes(r["alertes"]) == [("172.20.0.3", "172.20.0.2", "9000")]


@pytest.mark.parametrize("pol,attendu", [(DECLAREE, 0), (NON_DECLAREE, 1)])
def test_zeek_pinot_via_conn_log(pol, attendu):
    r = z.analyser_zeek_http(PINOT_ZEEK, politique=pol)
    assert len(_sortantes(r["alertes"])) == attendu


def test_seule_une_ip_de_serveur_mcp_declenche():
    # Le client (non serveur MCP) qui initie vers le serveur n'est pas signalé.
    flux = [("172.20.0.4", "172.20.0.2", 9000)]
    assert c.alertes_connectivite_sortante(flux, {"172.20.0.3"}, NON_DECLAREE) == []
