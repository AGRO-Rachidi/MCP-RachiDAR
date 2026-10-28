#!/usr/bin/env python3
"""
Tests du résultat de la requête (M4.1, affiné en M5.4) : chaque alerte porte
un résultat (ACCEPTE, REFUS_AUTH, ERREUR, INCONNU) et sa sévérité en dépend
(table SEVERITES, docs/SEVERITE.md).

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
    assert c.resultat_reponse(200, erreur_json_rpc=True) == c.ERREUR
    assert c.resultat_reponse(401) == c.REFUS_AUTH
    assert c.resultat_reponse(403) == c.REFUS_AUTH
    assert c.resultat_reponse(404) == c.ERREUR     # Inspector vuln : "session absente"
    assert c.resultat_reponse(421) == c.ERREUR
    assert c.resultat_reponse(500) == c.ERREUR
    assert c.resultat_reponse(None) == c.INCONNU


def test_table_de_severite():
    s = c.severite_selon_resultat
    # REFUS_AUTH sur une requête sans auth PROUVE que le serveur exige l'auth :
    # comportement sain -> basse. ERREUR (traité sans refus d'auth, ex. 404
    # session) reste préoccupant -> haut.
    assert s("AUTH_ABSENTE", c.ACCEPTE) == "CRITIQUE"
    assert s("AUTH_ABSENTE", c.REFUS_AUTH) == "BASSE"
    assert s("AUTH_ABSENTE", c.ERREUR) == "HAUTE"
    assert s("AUTH_ABSENTE", c.INCONNU) == "HAUTE"
    # Une attaque bloquée (refus d'auth ou erreur) reste une tentative à suivre.
    assert s("REBINDING_DNS", c.REFUS_AUTH) == "MOYENNE"
    assert s("REBINDING_DNS", c.ERREUR) == "MOYENNE"
    assert s("DESYNC_EN_TETE_CORPS", c.ACCEPTE) == "HAUTE"
    assert s("DESYNC_EN_TETE_CORPS", c.ERREUR) == "MOYENNE"
    # Compatibilité avec l'ancienne fonction de la mission 3.
    assert c.severite_desync(400) == "MOYENNE" and c.severite_desync(200) == "HAUTE"


def test_resultat_serveur_agrege():
    assert c.resultat_serveur([c.REFUS_AUTH, c.ACCEPTE]) == c.ACCEPTE
    assert c.resultat_serveur([c.REFUS_AUTH, c.ERREUR]) == c.ERREUR
    assert c.resultat_serveur([c.REFUS_AUTH]) == c.REFUS_AUTH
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
        assert a["resultat"] in c.RESULTATS
        cle = (str(a.get("client_ip")), str(a.get("client_port")))
        if cle in etiq:
            attendu = c.resultat_reponse(int(etiq[cle]["code_http"]))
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
            assert a["resultat"] == c.resultat_reponse(int(etiq[cle]["code_http"]))


def test_temoin_corrige_rebinding_distinct():
    """Cas réel : même Host usurpé, 200 (vuln) contre 403 (témoin). Le témoin
    donne REFUS_AUTH (403), distinct de l'ACCEPTE du vulnérable."""
    pytest.importorskip("scapy", reason="scapy requis pour lire un PCAP")
    import mcp_fingerprint as m
    r = m.analyser_pcap(os.path.join(ICI, "fixtures", "demo-mcp.pcap"))
    par_port = {}
    for a in r["alertes"]:
        if a["type"] == "REBINDING_DNS" and a.get("host_declare") == "evil.attacker.example":
            par_port[a["serveur_port"]] = (a["resultat"], a["severite"])
    assert par_port[6300] == (c.ACCEPTE, "HAUTE")        # vulnérable (200)
    assert par_port[6301] == (c.REFUS_AUTH, "MOYENNE")   # témoin corrigé (403)
