#!/usr/bin/env python3
"""
Tests de la politique déclarative (policy/mcp_autorises.yml) et de son effet
sur les deux sondes, sur les captures RÉELLES du labo.

Les alertes attendues avec politique sont écrites dans la colonne
alertes_politique_attendues des étiquettes, par le script qui génère le
trafic : la vérité terrain reste indépendante des sondes.
"""

import os
import sys

import pytest

from politique import Politique, alertes_serveurs_non_declares

ICI = os.path.dirname(__file__)
RACINE = os.path.dirname(ICI)
sys.path.insert(0, os.path.join(RACINE, "scripts"))
import comparer_attendu_obtenu as comp  # noqa: E402

POLITIQUE = os.path.join(RACINE, "policy", "mcp_autorises.yml")
PCAP_2026 = os.path.join(ICI, "fixtures", "mcp-2026.pcap")
ETIQ_2026 = os.path.join(ICI, "fixtures", "mcp-2026.labels.csv")


@pytest.fixture
def pol():
    return Politique.charger(POLITIQUE)


IP_2026 = "172.20.10.41"      # adresse fixe de target-mcp-2026 (docker-compose.yml)


def test_identification_par_nom_et_port():
    """Une entrée SANS IP reste reconnue par son nom, et seulement sur son port."""
    p = Politique({"serveurs": [{"nom": "dhcp", "noms_dns": ["mcp.interne"], "port": 6400}]})
    assert p.entree_pour("10.9.9.9", 6400, {"mcp.interne:6400"})["nom"] == "dhcp"
    assert p.entree_pour("10.9.9.9", 6401, {"mcp.interne:6401"}) is None


def test_host_usurpe_ne_rend_pas_un_serveur_declare_non_declare(pol):
    # L'IP déclarée suffit, même si le seul Host vu est celui de l'attaquant...
    assert pol.entree_pour(IP_2026, 6400, {"evil.attacker.example:6400"}) is not None
    # ... et, sans IP déclarée, un nom légitime parmi des Host usurpés suffit.
    p = Politique({"serveurs": [{"nom": "dhcp", "noms_dns": ["mcp.interne"], "port": 6400}]})
    assert p.entree_pour("10.9.9.9", 6400, {"evil.attacker.example", "mcp.interne"})


@pytest.mark.parametrize("host", ["localhost:6400", "sentinel-target-mcp-2026:6400",
                                  "127.0.0.1:6400"])
def test_serveur_fantome_avec_host_declare_reste_non_declare(pol, host):
    """Audit du 2026-12-10, constat 3 : le Host est écrit par le CLIENT. Un serveur
    fantôme, à une autre adresse, ne doit pas hériter d'une entrée déclarée."""
    assert pol.entree_pour("10.9.9.9", 6400, {host}) is None
    a = alertes_serveurs_non_declares(pol, {("10.9.9.9", 6400): {host}}, "t")
    assert [x["type"] for x in a] == ["SERVEUR_NON_DECLARE"]


def test_localhost_nidentifie_jamais_un_serveur():
    """Même une entrée sans IP ne peut pas être reconnue par « localhost »."""
    p = Politique({"serveurs": [{"nom": "x", "noms_dns": ["localhost"], "port": 6400}]})
    assert p.entree_pour("10.9.9.9", 6400, {"localhost:6400"}) is None


def test_ip_fixe_prioritaire():
    p = Politique({"serveurs": [{"nom": "fixe", "ip": "10.0.0.7", "port": 9000}]})
    assert p.entree_pour("10.0.0.7", 9000, set())["nom"] == "fixe"


def test_outils_et_versions(pol):
    e = pol.entree_pour(IP_2026, 6400, {"localhost"})
    assert pol.outil_autorise(e, "lire_capteur")
    assert not pol.outil_autorise(e, "arreter_ligne")
    assert pol.version_autorisee("2026-07-28")
    assert not pol.version_autorisee("2025-06-18")
    assert pol.version_autorisee("")   # inconnue : on ne conclut pas


def test_serveur_non_declare(pol):
    a = alertes_serveurs_non_declares(
        pol, {(IP_2026, 6400): {"localhost:6400"}, ("1.2.3.5", 7777): {"x"}}, "t")
    assert [(x["serveur_port"], x["type"]) for x in a] == [(7777, "SERVEUR_NON_DECLARE")]


def test_sans_politique_aucune_alerte_de_gouvernance():
    assert alertes_serveurs_non_declares(None, {("1.2.3.4", 1): set()}, "t") == []


def test_pcap_2026_avec_politique_conforme(pol, tmp_path):
    pytest.importorskip("scapy", reason="scapy requis pour lire un PCAP")
    import mcp_fingerprint as m
    sortie = tmp_path / "a.jsonl"
    m.analyser_pcap(PCAP_2026, chemin_log=str(sortie), politique=pol)
    lignes, conformes, niveau_serveur, orphelines = comp.comparer(
        ETIQ_2026, str(sortie), avec_politique=True)
    assert (conformes, len(lignes)) == (18, 18), [
        (e["scenario"], e["cible"], att, obt) for e, att, obt, ok in lignes if not ok]
    assert {(a["type"], a["serveur_port"]) for a in niveau_serveur
            if a["type"] == "SERVEUR_NON_DECLARE"} == {("SERVEUR_NON_DECLARE", 6401)}
