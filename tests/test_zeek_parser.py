#!/usr/bin/env python3
"""
Tests du parser Zeek, et cohérence avec l'analyseur PCAP sur le même trafic.

Les fixtures Zeek sont forgées à la main (voir tests/fixtures/zeek/README.md),
représentatives du trafic de démonstration. On vérifie :
  1. le parser lit les formats JSON et TSV et donne le même résultat ;
  2. ce que Zeek voit (REBINDING_DNS, présence serveur) est cohérent avec
     l'analyseur PCAP ;
  3. ce que Zeek ne peut pas voir (INVENTAIRE_OUTILS_EXPOSE) est bien absent,
     conformément à la limite documentée.
"""

import os
import zeek_parser as z

ICI = os.path.dirname(__file__)
ZEEK_JSON = os.path.join(ICI, "fixtures", "zeek", "http.json.log")
ZEEK_TSV = os.path.join(ICI, "fixtures", "zeek", "http.tsv.log")


def _types(rapport):
    return sorted(a["type"] for a in rapport["alertes"])


def test_zeek_json_rebinding():
    r = z.analyser_zeek_http(ZEEK_JSON)
    assert r["serveurs_mcp_vus"] == 1
    assert _types(r) == ["REBINDING_DNS"]
    assert r["auth_indeterminee"] is True


def test_zeek_json_et_tsv_coherents():
    rj = z.analyser_zeek_http(ZEEK_JSON)
    rt = z.analyser_zeek_http(ZEEK_TSV)
    # Les deux formats détectent le même rebinding (TSV réduit, mais le cas
    # Host usurpé y est présent).
    assert "REBINDING_DNS" in _types(rj)
    assert "REBINDING_DNS" in _types(rt)


def test_zeek_ne_voit_pas_inventaire():
    # Le corps JSON-RPC est absent de http.log : la classe qui dépend de la
    # méthode tools/list ne doit jamais apparaître côté Zeek.
    r = z.analyser_zeek_http(ZEEK_JSON)
    assert "INVENTAIRE_OUTILS_EXPOSE" not in _types(r)


def test_coherence_avec_pcap_sur_rebinding():
    """REBINDING_DNS détecté par Zeek ET par l'analyseur PCAP (si scapy là)."""
    import pytest
    pytest.importorskip("scapy", reason="scapy requis pour l'analyseur PCAP")
    import mcp_fingerprint as m
    pcap = os.path.join(ICI, "fixtures", "demo-mcp.pcap")
    rap_pcap = m.analyser_pcap(pcap)
    types_pcap = {a["type"] for a in rap_pcap["alertes"]}
    types_zeek = {a["type"] for a in z.analyser_zeek_http(ZEEK_JSON)["alertes"]}
    # Intersection attendue : REBINDING_DNS, vu par les deux sondes.
    assert "REBINDING_DNS" in types_pcap
    assert "REBINDING_DNS" in types_zeek
    # Zeek est un sous-ensemble : il ne voit pas l'inventaire que voit le PCAP.
    assert "INVENTAIRE_OUTILS_EXPOSE" in types_pcap
    assert "INVENTAIRE_OUTILS_EXPOSE" not in types_zeek
