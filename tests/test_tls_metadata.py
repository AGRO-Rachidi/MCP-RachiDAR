#!/usr/bin/env python3
"""
Tests du module d'analyse TLS (SNI + JA3) sans scapy ni réseau.

On fabrique un ClientHello TLS réaliste en octets, puis :
  1. on le parse directement (parser_client_hello) ;
  2. on l'emballe dans un pcap Ethernet/IPv4/TCP écrit à la main et on
     vérifie la chaîne complète analyser_tls().
"""

import os
import struct
import tempfile

import tls_metadata as t


# --------------------------------------------------------------------- #
# Fabrication d'un ClientHello                                           #
# --------------------------------------------------------------------- #

def _ext(ext_type, corps):
    return struct.pack(">HH", ext_type, len(corps)) + corps


def construire_client_hello(sni="inspector.mcp.local"):
    sni_b = sni.encode()
    # extension server_name
    server_name = struct.pack(">B", 0) + struct.pack(">H", len(sni_b)) + sni_b
    sn_list = struct.pack(">H", len(server_name)) + server_name
    ext_sni = _ext(0x0000, sn_list)
    # supported_groups (2 courbes) et ec_point_formats
    ext_groups = _ext(0x000a, struct.pack(">H", 4) + struct.pack(">HH", 29, 23))
    ext_fmt = _ext(0x000b, struct.pack(">B", 1) + struct.pack(">B", 0))
    extensions = ext_sni + ext_groups + ext_fmt

    ciphers = struct.pack(">HH", 0x1301, 0x1302)  # 2 suites TLS1.3
    corps = (
        struct.pack(">H", 0x0303)          # client_version TLS1.2
        + b"\x00" * 32                      # random
        + struct.pack(">B", 0)              # session id len 0
        + struct.pack(">H", len(ciphers)) + ciphers
        + struct.pack(">B", 1) + struct.pack(">B", 0)   # compression null
        + struct.pack(">H", len(extensions)) + extensions
    )
    handshake = struct.pack(">B", 0x01) + struct.pack(">I", len(corps))[1:] + corps
    record = struct.pack(">BHH", 0x16, 0x0301, len(handshake)) + handshake
    return record


def _ecrire_pcap_ethernet(chemin, payload_tcp):
    """Écrit un pcap classique (EN10MB) : 1 paquet Eth/IPv4/TCP."""
    eth = b"\x00" * 12 + struct.pack(">H", 0x0800)
    # IPv4 header (20 octets), proto TCP (6)
    tcp = struct.pack(">HH", 50000, 443) + b"\x00" * 8 + \
        struct.pack(">BB", 5 << 4, 0) + b"\x00" * 6 + payload_tcp
    total_ip = 20 + len(tcp)
    ip = struct.pack(">BBH", 0x45, 0, total_ip) + b"\x00" * 5 + \
        struct.pack(">B", 6) + b"\x00\x00" + \
        bytes([127, 0, 0, 1]) + bytes([127, 0, 0, 1])
    trame = eth + ip + tcp
    with open(chemin, "wb") as f:
        f.write(struct.pack("<IHHiIII", 0xa1b2c3d4, 2, 4, 0, 0, 65535, 1))
        f.write(struct.pack("<IIII", 0, 0, len(trame), len(trame)))
        f.write(trame)


# --------------------------------------------------------------------- #
# Tests                                                                 #
# --------------------------------------------------------------------- #

def test_parser_sni():
    ch = t.parser_client_hello(construire_client_hello("serveur.mcp.test"))
    assert ch is not None
    assert ch["sni"] == "serveur.mcp.test"


def test_ja3_deterministe():
    ch1 = t.parser_client_hello(construire_client_hello())
    ch2 = t.parser_client_hello(construire_client_hello())
    assert ch1["ja3_hash"] == ch2["ja3_hash"]
    assert len(ch1["ja3_hash"]) == 32            # MD5 hex
    # JA3 attendu : version,ciphers,extensions,courbes,formats
    assert ch1["ja3"].startswith("771,4865-4866,0-10-11,29-23,0")


def test_rejette_non_tls():
    assert t.parser_client_hello(b"GET / HTTP/1.1\r\n") is None


def test_chaine_complete_pcap():
    with tempfile.TemporaryDirectory() as d:
        pcap = os.path.join(d, "tls.pcap")
        log = os.path.join(d, "tls.log")
        _ecrire_pcap_ethernet(pcap, construire_client_hello("mcp.exemple.io"))
        ev = t.analyser_tls(pcap, chemin_log=log,
                            indices_sni=["mcp"], ja3_connus=None)
        assert len(ev) == 1
        assert ev[0]["sni"] == "mcp.exemple.io"
        assert ev[0]["serveur_port"] == 443
        assert ev[0]["mcp_probable_par_sni"] is True
        assert os.path.exists(log)


def test_ja3_inattendu():
    with tempfile.TemporaryDirectory() as d:
        pcap = os.path.join(d, "tls.pcap")
        _ecrire_pcap_ethernet(pcap, construire_client_hello())
        # liste blanche contenant un faux JA3 -> le vrai est "inattendu"
        ev = t.analyser_tls(pcap, ja3_connus={"ffffffffffffffffffffffffffffffff"})
        assert ev[0]["ja3_inattendu"] is True
