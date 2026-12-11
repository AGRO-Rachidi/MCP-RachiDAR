#!/usr/bin/env python3
"""Audit du 2026-12-10 : constats 4, 8 et 13 (lecture du transport), et deux défauts
trouvés en les corrigeant (taille de bloc négative, bourrage Ethernet).

Chaque test échoue sur le code de v0.10-article.
"""

import gzip
import json

import pytest

import mcp_common as mc

LISTE = '{"jsonrpc":"2.0","method":"tools/list","id":1}'
C, S = "172.20.30.9", "172.20.10.21"


def decouper(octets, **k):
    return [(m["premiere_ligne"], m["corps"]) for m in mc.decouper_messages_http(octets, **k)]


def requete(corps=LISTE, plus="", methode="POST"):
    corps = corps.encode() if isinstance(corps, str) else corps
    return (f"{methode} /mcp HTTP/1.1\r\nHost: {S}:6300\r\n{plus}"
            f"Content-Length: {len(corps)}\r\n\r\n").encode() + corps


def reponse(corps='{"jsonrpc":"2.0","id":1,"result":{}}', code="200 OK"):
    return f"HTTP/1.1 {code}\r\nContent-Length: {len(corps)}\r\n\r\n{corps}".encode()


def analyser(tmp_path, paquets):
    pytest.importorskip("scapy", reason="scapy requis")
    from scapy.all import wrpcap
    import mcp_fingerprint as mf
    f = tmp_path / "c.pcap"
    wrpcap(str(f), paquets)
    return mf.analyser_pcap(str(f))["alertes"]


def paquets(req, rep=None, ip=None, client=C, serveur=S):
    from scapy.all import IP, TCP, Raw
    ip = ip or IP
    p = [ip(src=client, dst=serveur) / TCP(sport=40001, dport=6300, flags="PA", seq=2) / Raw(req)]
    if rep is not None:
        p.append(ip(src=serveur, dst=client) / TCP(sport=6300, dport=40001, flags="PA", seq=9) / Raw(rep))
    return p


def auth(alertes):
    return [a for a in alertes if a["type"] == "AUTH_ABSENTE"]


# --- Constat 4 : réponses sans corps ------------------------------------------------

@pytest.mark.parametrize("statut", ["100 Continue", "103 Early Hints"])
def test_audit4_reponse_intermediaire(statut):
    flux = f"HTTP/1.1 {statut}\r\n\r\n".encode() + reponse("{}")
    assert decouper(flux) == [("HTTP/1.1 200 OK", "{}")]


@pytest.mark.parametrize("statut", ["204 No Content", "304 Not Modified"])
def test_audit4_reponse_sans_corps(statut):
    flux = f"HTTP/1.1 {statut}\r\n\r\n".encode() + reponse("{}")
    assert decouper(flux)[1] == ("HTTP/1.1 200 OK", "{}")


def test_audit4_100_continue_ne_cache_plus_l_acces(tmp_path):
    a = auth(analyser(tmp_path, paquets(
        requete(), b"HTTP/1.1 100 Continue\r\n\r\n" + reponse())))
    assert [(x["code_http"], x["resultat"], x["severite"]) for x in a] == [(200, "ACCEPTE", "CRITIQUE")]


def test_audit4_head_ne_decale_pas_les_reponses(tmp_path):
    a = auth(analyser(tmp_path, paquets(
        requete("", methode="HEAD") + requete(),
        b"HTTP/1.1 404 Not Found\r\nContent-Length: 500\r\n\r\n" + reponse())))
    assert [x["code_http"] for x in a] == [200]


# --- Constat 8 : angles morts de lecture --------------------------------------------

def test_audit8_fins_de_ligne_lf():
    assert decouper(requete().replace(b"\r\n", b"\n")) == [("POST /mcp HTTP/1.1", LISTE)]


def test_audit8_chunked_l_emporte_sur_content_length():
    flux = (b"POST /mcp HTTP/1.1\r\nContent-Length: 1\r\nTransfer-Encoding: chunked\r\n\r\n"
            + f"{len(LISTE):x}\r\n{LISTE}\r\n0\r\n\r\n".encode())
    assert decouper(flux) == [("POST /mcp HTTP/1.1", LISTE)]


@pytest.mark.parametrize("corps,plus", [
    (LISTE.encode("utf-8-sig"), ""),
    (LISTE.encode("utf-16"), ""), (LISTE.encode("utf-16-le"), ""), (LISTE.encode("utf-32"), ""),
    (gzip.compress(LISTE.encode()), "Content-Encoding: gzip\r\n"),
])
def test_audit8_corps_code_autrement(corps, plus):
    [m] = mc.decouper_messages_http(requete(corps, plus))
    assert mc.extraire_json_rpc(m["corps"])["method"] == "tools/list"


def test_audit8_bombe_de_decompression_bornee():
    bombe = gzip.compress(b"0" * (20 * 1024 * 1024))
    [m] = mc.decouper_messages_http(requete(bombe, "Content-Encoding: gzip\r\n"))
    assert len(m["corps"]) <= mc.CORPS_DECOMPRESSE_MAX


def test_audit8_ipv6(tmp_path):
    pytest.importorskip("scapy")
    from scapy.all import IPv6
    a = auth(analyser(tmp_path, paquets(requete(), reponse(), ip=IPv6,
                                        client="fd00::9", serveur="fd00::21")))
    assert [(x["serveur_ip"], x["resultat"]) for x in a] == [("fd00::21", "ACCEPTE")]


@pytest.mark.parametrize("inverse", [False, True])
def test_audit8_fragments_ip(tmp_path, inverse):
    pytest.importorskip("scapy")
    from scapy.all import fragment
    p = paquets(requete(), reponse())
    morceaux = fragment(p[0], fragsize=48)
    assert len(morceaux) > 1
    a = auth(analyser(tmp_path, (morceaux[::-1] if inverse else morceaux) + p[1:]))
    assert [x["resultat"] for x in a] == ["ACCEPTE"]


# --- Trouvés en corrigeant (2026-12-11) ----------------------------------------------

@pytest.mark.parametrize("taille", ["-6", "-7", "+2", "0x2", "1_0", ""])
def test_taille_de_bloc_invalide_ne_boucle_pas(taille):
    """Avant : « -6 » faisait reculer la lecture, boucle infinie sur UN message."""
    flux = f"POST /mcp HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n{taille}\r\n{{}}".encode()
    assert len(mc.decouper_messages_http(flux)) == 1


def test_bourrage_ethernet_n_est_pas_une_charge(tmp_path):
    """L'ACK du serveur, complété à 60 octets par la carte réseau, décalait sa réponse."""
    pytest.importorskip("scapy")
    from scapy.all import Ether, IP, TCP
    req, rep = [Ether(dst="02:00:00:00:00:01") / p for p in paquets(requete(), reponse())]
    ack = Ether(dst="02:00:00:00:00:01") / IP(src=S, dst=C) / TCP(sport=6300, dport=40001, flags="A", seq=9)
    ack = Ether(bytes(ack) + b"\0" * 6)
    for i, p in enumerate((req, ack, rep)):
        p.time = 1000 + i
    a = auth(analyser(tmp_path, [req, ack, rep]))
    assert [x["resultat"] for x in a] == ["ACCEPTE"]


# --- Constat 13 : trafic vu d'un seul côté --------------------------------------------

def test_audit13_trafic_d_un_seul_cote_plafonne(tmp_path):
    import constats as cst
    alertes = analyser(tmp_path, paquets(requete()))
    assert auth(alertes)                                       # toujours signalé
    assert all(a["connexion_confirmee"] is False for a in alertes if a.get("client_port"))
    assert {a["severite"] for a in alertes} <= {"MOYENNE", "BASSE", "INFO"}
    # Même un événement qui prétend au succès reste plafonné dans les constats.
    c = cst.construire([dict(auth(alertes)[0], resultat="ACCEPTE", methode="tools/call")])
    assert [x["severite"] for x in c] == ["MOYENNE"]


def test_audit13_les_deux_cotes_gravite_pleine(tmp_path):
    a = auth(analyser(tmp_path, paquets(requete(), reponse())))
    assert a[0]["severite"] == "CRITIQUE" and "connexion_confirmee" not in a[0]
