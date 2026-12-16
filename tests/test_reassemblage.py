#!/usr/bin/env python3
"""
Tests du réassemblage TCP et du découpage HTTP (mcp_common).

Origine : sur la capture RÉELLE de mcp-pinot, la réponse à tools/list est
découpée en trois segments (270, 6 795 et 5 octets) et encodée en chunked.
Lue paquet par paquet, la liste des 15 outils exposés était perdue. Ces
tests figent la correction et les cas difficiles du réassemblage.
"""

import os
import sys

import pytest

import mcp_common as c

ICI = os.path.dirname(__file__)
sys.path.insert(0, os.path.join(os.path.dirname(ICI), "scripts"))
import comparer_attendu_obtenu as comp  # noqa: E402


def test_message_coupe_en_plusieurs_segments():
    req = b'POST /mcp HTTP/1.1\r\nHost: a\r\nContent-Length: 13\r\n\r\n{"method":1}\n'
    segs = [(1000, 1.0, req[:20]), (1020, 1.1, req[20:40]), (1040, 1.2, req[40:])]
    flux, reperes = c.reassembler_flux(segs)
    assert flux == req
    m = c.decouper_messages_http(flux)
    assert len(m) == 1 and m[0]["corps"] == '{"method":1}\n'


def test_ordre_d_arrivee_desordonne_et_retransmission():
    data = b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok"
    segs = [(10 + 17, 2.0, data[17:]), (10, 1.0, data[:17]), (10, 1.5, data[:17])]
    flux, _ = c.reassembler_flux(segs)
    assert flux == data


def test_recouvrement_contradictoire_conserve():
    # Deux versions différentes des mêmes octets : les deux sont gardées.
    a = b"POST /mcp HTTP/1.1\r\nContent-Length: 1\r\n\r\nA"
    b = b"POST /mcp HTTP/1.1\r\nContent-Length: 1\r\n\r\nB"
    # (Pentest L2 : dans des lectures SÉPARÉES ; bout à bout, elles se rendaient illisibles.)
    lectures = c.versions_flux([(0, 1.0, a), (0, 2.0, b)])
    corps = [[m["corps"] for m in c.decouper_messages_http(f)] for f, _ in lectures]
    assert corps == [["A"], ["B"], ["A", "B"]]


def test_corps_chunked_decode():
    corps = b'data: {"jsonrpc":"2.0"}\n\n'
    flux = (b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n"
            + format(len(corps), "x").encode() + b"\r\n" + corps + b"\r\n0\r\n\r\n")
    m = c.decouper_messages_http(flux)
    assert m[0]["corps"] == corps.decode()


def test_keep_alive_deux_messages():
    r1 = b'POST /mcp HTTP/1.1\r\nContent-Length: 2\r\n\r\n{}'
    r2 = b'POST /mcp HTTP/1.1\r\nContent-Length: 3\r\n\r\n[1]'
    m = c.decouper_messages_http(r1 + r2)
    assert [x["corps"] for x in m] == ["{}", "[1]"]


def test_capture_reelle_pinot_outils_exposes_reconstitues(tmp_path):
    pytest.importorskip("scapy", reason="scapy requis pour lire un PCAP")
    import mcp_fingerprint as m
    pcap = os.path.join(ICI, "fixtures", "pinot.pcap")
    alertes = tmp_path / "a.jsonl"
    r = m.analyser_pcap(pcap, chemin_log=str(alertes))
    srv = r["serveurs_mcp"]
    assert len(srv) == 1 and srv[0]["port"] == 8080
    # Les 15 outils de mcp-pinot 3.0.1, lus dans la réponse chunked.
    assert len(srv[0]["outils_observes"]) == 15
    assert {"read_query", "create_schema", "update_table_config"} <= set(srv[0]["outils_observes"])
    lignes, conformes, _, orphelines = comp.comparer(
        os.path.join(ICI, "fixtures", "pinot.labels.csv"), str(alertes))
    assert (conformes, len(lignes)) == (6, 6)
    # Le relais mcp-pinot -> fake-pinot (port 9000) n'est pas du MCP : aucune alerte.
    assert not orphelines
