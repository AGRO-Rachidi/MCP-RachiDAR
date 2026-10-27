#!/usr/bin/env python3
"""
Tests de M4.2 : faux positifs de conception.

- REBINDING_DNS : motif (adresse IP contre nom non déclaré) ; domaines
  internes et noms courts déclarés par la politique, sans liste en dur.
- FREQUENCE_ANORMALE : seuil configurable, calibré par défaut.
"""

import os

import pytest

import mcp_common as c
from politique import Politique

ICI = os.path.dirname(__file__)


def test_motif_ip_contre_nom():
    assert c.motif_rebinding("203.0.113.9") == "host_ip_differente"
    assert c.motif_rebinding("evil.attacker.example") == "nom_non_declare"
    ev = c.evaluer_requete({"host": "203.0.113.9:8080"}, "tools/list", "10.0.0.5")
    assert ev["motif_rebinding"] == "host_ip_differente"


def test_domaines_internes_suffixe():
    e = {"host": "mcp.usine.local:8080"}
    assert c.verifier_incoherence_host(e, "10.0.0.5")[0] is True
    assert c.verifier_incoherence_host(e, "10.0.0.5",
                                       domaines_internes=[".usine.local"])[0] is False
    # Un suffixe ne doit pas valider un domaine qui le CONTIENT seulement.
    e2 = {"host": "usine.local.attacker.example"}
    assert c.verifier_incoherence_host(e2, "10.0.0.5",
                                       domaines_internes=["usine.local"])[0] is True


def test_noms_courts_internes_optionnel():
    e = {"host": "sentinel-target-dnsrebind-patched:6301"}
    assert c.verifier_incoherence_host(e, "172.20.0.2")[0] is True     # défaut prudent
    assert c.verifier_incoherence_host(e, "172.20.0.2",
                                       noms_courts_internes=True)[0] is False
    # Une adresse IP n'est jamais un "nom court".
    assert c.verifier_incoherence_host({"host": "8.8.8.8"}, "172.20.0.2",
                                       noms_courts_internes=True)[0] is True


def test_ipv6_entre_crochets():
    assert c.verifier_incoherence_host({"host": "[::1]:8080"}, "10.0.0.1")[0] is False


def test_frequence_par_couple_et_seuil():
    h = {("10.0.0.9", "10.0.0.5", 6400): [0.1 * i for i in range(20)],
         ("10.0.0.8", "10.0.0.5", 6400): [0.1 * i for i in range(5)]}
    a = c.alertes_frequence(h)                       # seuil calibré 18 en 10 s
    assert [(x["client_ip"], x["nb_appels"]) for x in a] == [("10.0.0.9", 20)]
    assert c.alertes_frequence(h, fenetre=10, seuil=50) == []


def test_politique_redefinit_seuil_et_domaines():
    p = Politique({"domaines_internes": [".usine.local"], "noms_courts_internes": True,
                   "frequence": {"fenetre_secondes": 5, "seuil_appels": 30}})
    assert p.domaines_internes == [".usine.local"] and p.noms_courts_internes
    assert (p.frequence_fenetre, p.frequence_seuil) == (5.0, 30)
    defaut = Politique({})
    assert (defaut.frequence_fenetre, defaut.frequence_seuil) == (
        c.FREQUENCE_FENETRE_DEFAUT, c.FREQUENCE_SEUIL_DEFAUT)


def test_capture_reelle_noms_courts_suppriment_L08(tmp_path):
    """Cas réel L08 : nom de conteneur légitime, faux positif supprimé par
    noms_courts_internes ; L07 (Host usurpé public) reste détecté."""
    pytest.importorskip("scapy", reason="scapy requis pour lire un PCAP")
    import mcp_fingerprint as m
    pol = Politique({"noms_courts_internes": True})
    r = m.analyser_pcap(os.path.join(ICI, "fixtures", "demo-mcp.pcap"), politique=pol)
    hosts = sorted(a["host_declare"] for a in r["alertes"] if a["type"] == "REBINDING_DNS")
    assert hosts == ["evil.attacker.example", "evil.attacker.example"]
    assert all(a.get("motif") == "nom_non_declare" for a in r["alertes"]
               if a["type"] == "REBINDING_DNS")
