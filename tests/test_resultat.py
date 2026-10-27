#!/usr/bin/env python3
"""
Tests de M4.1 : chaque alerte porte le résultat de la requête (ACCEPTE,
REJETE, INCONNU), et sa sévérité en dépend (table SEVERITES, docs/SEVERITE.md).

Vérité terrain : le code HTTP réellement renvoyé est écrit dans les
étiquettes par le script de génération (curl %{http_code}), indépendamment
des sondes. On vérifie que les deux sondes en déduisent le bon résultat.
"""

import csv
import os

import pytest

import mcp_common as c
import zeek_parser as z

ICI = os.path.dirname(__file__)
CAPTURES = ["demo-mcp", "pinot", "mcp-2026"]
ZEEK = {"demo-mcp": os.path.join(ICI, "fixtures", "zeek", "http.log"),
        "pinot": os.path.join(ICI, "fixtures", "zeek", "pinot", "http.log"),
        "mcp-2026": os.path.join(ICI, "fixtures", "zeek", "mcp-2026", "http.log")}


def test_resultat_reponse():
    assert c.resultat_reponse(200) == c.ACCEPTE
    assert c.resultat_reponse("202") == c.ACCEPTE
    assert c.resultat_reponse(200, erreur_json_rpc=True) == c.REJETE
    assert c.resultat_reponse(403) == c.REJETE
    assert c.resultat_reponse(421) == c.REJETE
    assert c.resultat_reponse(None) == c.INCONNU


def test_table_de_severite():
    s = c.severite_selon_resultat
    # Un rejet d'une requête sans authentification PROUVE que le serveur
    # exige l'authentification : trace gardée, gravité basse.
    assert s("AUTH_ABSENTE", c.ACCEPTE) == "CRITIQUE"
    assert s("AUTH_ABSENTE", c.REJETE) == "BASSE"
    assert s("AUTH_ABSENTE", c.INCONNU) == "HAUTE"
    # Une attaque bloquée reste une tentative réelle à investiguer.
    assert s("REBINDING_DNS", c.REJETE) == "MOYENNE"
    assert s("DESYNC_EN_TETE_CORPS", c.ACCEPTE) == "HAUTE"
    assert s("DESYNC_EN_TETE_CORPS", c.REJETE) == "MOYENNE"
    # Compatibilité avec l'ancienne fonction de la mission 3.
    assert c.severite_desync(400) == "MOYENNE" and c.severite_desync(200) == "HAUTE"


def test_resultat_serveur_agrege():
    assert c.resultat_serveur([c.REJETE, c.ACCEPTE]) == c.ACCEPTE
    assert c.resultat_serveur([c.REJETE]) == c.REJETE
    assert c.resultat_serveur([]) == c.INCONNU


def _attendu_par_flux(capture):
    with open(os.path.join(ICI, "fixtures", f"{capture}.labels.csv"), encoding="utf-8") as f:
        return {(l["ip_client"], l["port_client"]): l for l in csv.DictReader(f)}


@pytest.mark.parametrize("capture", CAPTURES)
def test_pcap_resultat_conforme_aux_codes_reels(capture):
    pytest.importorskip("scapy", reason="scapy requis pour lire un PCAP")
    import mcp_fingerprint as m
    etiq = _attendu_par_flux(capture)
    r = m.analyser_pcap(os.path.join(ICI, "fixtures", f"{capture}.pcap"))
    vus = 0
    for a in r["alertes"]:
        assert a["resultat"] in (c.ACCEPTE, c.REJETE, c.INCONNU)
        cle = (str(a.get("client_ip")), str(a.get("client_port")))
        if cle in etiq:
            code = int(etiq[cle]["code_http"])
            attendu = c.ACCEPTE if 200 <= code < 300 else c.REJETE
            assert a["resultat"] == attendu, (capture, etiq[cle]["scenario"], a["type"])
            assert a["severite"] == c.severite_selon_resultat(a["type"], attendu)
            vus += 1
    assert vus > 0


@pytest.mark.parametrize("capture", CAPTURES)
def test_zeek_resultat_conforme_aux_codes_reels(capture):
    etiq = _attendu_par_flux(capture)
    for a in z.analyser_zeek_http(ZEEK[capture])["alertes"]:
        cle = (str(a.get("client_ip")), str(a.get("client_port")))
        if cle in etiq:
            code = int(etiq[cle]["code_http"])
            assert a["resultat"] == (c.ACCEPTE if 200 <= code < 300 else c.REJETE)


def test_temoin_corrige_rebinding_rejete():
    """Cas réel qui motive M4.1 : même Host usurpé, 200 contre 403."""
    pytest.importorskip("scapy", reason="scapy requis pour lire un PCAP")
    import mcp_fingerprint as m
    r = m.analyser_pcap(os.path.join(ICI, "fixtures", "demo-mcp.pcap"))
    par_port = {}
    for a in r["alertes"]:
        if a["type"] == "REBINDING_DNS" and a.get("host_declare") == "evil.attacker.example":
            par_port[a["serveur_port"]] = (a["resultat"], a["severite"])
    assert par_port[6300] == (c.ACCEPTE, "HAUTE")     # vulnérable
    assert par_port[6301] == (c.REJETE, "MOYENNE")    # témoin corrigé
