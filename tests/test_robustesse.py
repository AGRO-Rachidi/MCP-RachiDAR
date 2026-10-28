#!/usr/bin/env python3
"""
Tests de robustesse (M4.6) : rebouclage des numéros de séquence TCP et
détection d'un serveur contacté sous plusieurs identités d'hôte.
"""

import os

import pytest

import mcp_common as c

ICI = os.path.dirname(__file__)
MODULO = 1 << 32


def test_rebouclage_sequence_tcp():
    """Un message dont les numéros de séquence passent par zéro (2^32) est
    réassemblé correctement, car on travaille sur un décalage modulo 2^32."""
    isn = MODULO - 10
    req = b"POST /mcp HTTP/1.1\r\nContent-Length: 2\r\n\r\n{}"
    segs = [(isn, 1.0, req[:8]),
            ((isn + 8) % MODULO, 1.1, req[8:20]),
            ((isn + 20) % MODULO, 1.2, req[20:])]
    flux, _ = c.reassembler_flux(segs)
    assert flux == req
    assert c.decouper_messages_http(flux)[0]["corps"] == "{}"


def test_rebouclage_ne_casse_pas_le_cas_normal():
    data = b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok"
    segs = [(1000, 1.0, data[:17]), (1017, 1.1, data[17:])]
    flux, _ = c.reassembler_flux(segs)
    assert flux == data


def test_hotes_multiples_fonction():
    hps = {("10.0.0.1", 6300): {"localhost:6300", "127.0.0.1",
                                "evil.example:6300", "10.0.0.1"},
           ("10.0.0.2", 6301): {"localhost"},
           ("10.0.0.3", 6302): {"a.interne:6302", "b.interne:6302"}}
    a = c.alertes_hotes_multiples(hps)
    ports = sorted(x["serveur_port"] for x in a)
    # 6300 : local (localhost/127.0.0.1/IP repliés) + evil = 2 identités.
    # 6301 : une seule identité -> pas d'alerte.
    # 6302 : deux noms internes distincts -> alerte.
    assert ports == [6300, 6302]


def test_formes_locales_repliees():
    # localhost, 127.0.0.1, ::1 et l'IP du serveur ne comptent que pour une.
    hps = {("10.0.0.5", 8080): {"localhost:8080", "127.0.0.1:8080",
                                "::1", "10.0.0.5:8080"}}
    assert c.alertes_hotes_multiples(hps) == []


def test_hotes_multiples_sur_capture_reelle():
    pytest.importorskip("scapy", reason="scapy requis pour lire un PCAP")
    import mcp_fingerprint as m
    r = m.analyser_pcap(os.path.join(ICI, "fixtures", "demo-mcp.pcap"))
    par_serveur = {a["serveur_port"]: a for a in r["alertes"]
                   if a["type"] == "HOTES_MULTIPLES"}
    # Les deux serveurs sont joints sous localhost, un Host usurpé et leur
    # nom de conteneur : trois identités chacun.
    assert set(par_serveur) == {6300, 6301}
    for a in par_serveur.values():
        assert "evil.attacker.example:" in " ".join(a["hotes_observes"])
    # Alerte de niveau serveur : pas de client_port.
    assert all("client_port" not in a for a in par_serveur.values())
