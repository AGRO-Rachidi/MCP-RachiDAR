#!/usr/bin/env python3
"""
MCP-RachiDAR, Suite de tests automatisés (réponse à l'autocritique
« aucune suite de tests automatisée »).

Ces tests n'exigent NI scapy NI Docker : ils exercent directement la
logique de détection pure (import paresseux de scapy côté analyseur).
Lancer avec :  pytest -q
"""

import pytest

import mcp_fingerprint as m
from corpus import CORPUS


# ------------------------------------------------------------------ #
# 1. Fonctions unitaires de détection                                 #
# ------------------------------------------------------------------ #

@pytest.mark.parametrize("en_tetes,attendu", [
    ({}, True),
    ({"host": "x"}, True),
    ({"authorization": "Bearer t"}, False),
    ({"x-api-key": "k"}, False),
    ({"x-auth-token": "t"}, False),
    ({"x-mcp-token": "t"}, False),
    ({"Authorization": "Bearer t"}, True),   # casse : en-têtes déjà en minuscules attendus
])
def test_auth_absente(en_tetes, attendu):
    absente, _ = m.verifier_auth_absente(en_tetes)
    assert absente is attendu


@pytest.mark.parametrize("host,ip,attendu", [
    ("127.0.0.1", "127.0.0.1", False),
    ("localhost", "127.0.0.1", False),
    ("127.0.0.1:6300", "127.0.0.1", False),
    ("attacker.evil.com", "127.0.0.1", True),
    ("local.attacker.test", "127.0.0.1", True),
    ("", "127.0.0.1", False),                # Host absent : pas d'incohérence
])
def test_incoherence_host(host, ip, attendu):
    incoherent, _ = m.verifier_incoherence_host({"host": host}, ip)
    assert incoherent is attendu


# ------------------------------------------------------------------ #
# 2. Parsing HTTP + JSON-RPC (pur et SSE)                             #
# ------------------------------------------------------------------ #

def test_parser_requete_http():
    payload = ("POST /mcp HTTP/1.1\r\nHost: 127.0.0.1\r\n"
               "Content-Type: application/json\r\n\r\n"
               '{"jsonrpc":"2.0","id":1,"method":"tools/list","params":{}}')
    r = m.parser_requete_http(payload)
    assert r["methode_http"] == "POST"
    assert r["chemin"] == "/mcp"
    assert r["en_tetes"]["host"] == "127.0.0.1"


def test_parser_requete_rejette_reponse():
    assert m.parser_requete_http("HTTP/1.1 200 OK\r\n\r\n") is None


def test_extraire_json_rpc_pur():
    rpc = m.extraire_json_rpc('{"jsonrpc":"2.0","method":"ping"}')
    assert rpc["method"] == "ping"


def test_extraire_json_rpc_sse():
    corps = 'event: message\ndata: {"jsonrpc":"2.0","method":"initialize"}\n\n'
    rpc = m.extraire_json_rpc(corps)
    assert rpc["method"] == "initialize"


def test_extraire_json_rpc_invalide():
    assert m.extraire_json_rpc("pas du json") is None


def test_extraire_json_rpc_lot_batch():
    # Evasion batch (M7.4) : la requete MCP est dans un tableau JSON-RPC.
    corps = ('[{"jsonrpc":"2.0","id":1,"method":"tools/list","params":{}}]')
    rpc = m.extraire_json_rpc(corps)
    assert rpc is not None and rpc["method"] == "tools/list"


def test_extraire_json_rpc_lot_benin_en_premier():
    # Astuce "benin en premier" : on doit quand meme retenir la requete MCP.
    corps = ('[{"jsonrpc":"2.0","id":1,"method":"ping"},'
             '{"jsonrpc":"2.0","id":2,"method":"tools/list","params":{}}]')
    rpc = m.extraire_json_rpc(corps)
    assert rpc is not None and rpc["method"] == "tools/list"


# ------------------------------------------------------------------ #
# 3. Source unique de vérité : evaluer_requete                        #
# ------------------------------------------------------------------ #

def test_evaluer_requete_malveillant_combo():
    ev = m.evaluer_requete({}, "tools/list", "127.0.0.1")
    assert set(ev["types_alertes"]) == {"AUTH_ABSENTE", "INVENTAIRE_OUTILS_EXPOSE"}


def test_evaluer_requete_benin_authentifie():
    ev = m.evaluer_requete({"authorization": "Bearer t", "host": "127.0.0.1"},
                           "tools/list", "127.0.0.1")
    assert ev["types_alertes"] == []


def test_inventaire_exige_tools_list():
    # tools/call sans auth : AUTH_ABSENTE mais PAS INVENTAIRE_OUTILS_EXPOSE
    ev = m.evaluer_requete({}, "tools/call", "127.0.0.1")
    assert "AUTH_ABSENTE" in ev["types_alertes"]
    assert "INVENTAIRE_OUTILS_EXPOSE" not in ev["types_alertes"]


# ------------------------------------------------------------------ #
# 4. Corpus complet : 0 faux positif, 0 faux négatif                  #
# ------------------------------------------------------------------ #

@pytest.mark.parametrize("ident,payload,ip_dst,attendus",
                         CORPUS, ids=[c[0] for c in CORPUS])
def test_corpus_chaque_cas(ident, payload, ip_dst, attendus):
    requete = m.parser_requete_http(payload)
    assert requete is not None, f"{ident} : requête HTTP non parsée"
    rpc = m.extraire_json_rpc(requete["corps"])
    assert rpc is not None
    obtenus = set(m.evaluer_requete(
        requete["en_tetes"], rpc["method"], ip_dst)["types_alertes"])
    assert obtenus == attendus, (
        f"{ident} : attendu {attendus}, obtenu {obtenus}")


def test_corpus_zero_faux_positif_global():
    """Garde-fou : aucune requête bénigne ne doit lever la moindre alerte."""
    for ident, payload, ip_dst, attendus in CORPUS:
        if attendus:
            continue
        requete = m.parser_requete_http(payload)
        rpc = m.extraire_json_rpc(requete["corps"])
        obtenus = m.evaluer_requete(
            requete["en_tetes"], rpc["method"], ip_dst)["types_alertes"]
        assert obtenus == [], f"Faux positif sur cas bénin {ident} : {obtenus}"
