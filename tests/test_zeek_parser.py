#!/usr/bin/env python3
"""
Tests du parser Zeek sur de VRAIS journaux Zeek, et cohérence avec
l'analyseur PCAP sur la MÊME capture réelle (tests/fixtures/demo-mcp.pcap).

Journaux produits par Zeek 9.0.0 (scripts/generer_logs_zeek.sh) :
  - http_standard.log : Zeek sans paquet (ce qu'a un SOC par défaut) ;
  - http.log / http.tsv.log : Zeek + zeek-mcp-sentinel, JSON et TSV.

On vérifie :
  1. avec le paquet, chaque flux lève exactement les alertes attendues
     (étiquettes indépendantes de la sonde), en JSON comme en TSV ;
  2. sans le paquet, seules les règles décidables sans authentification ni
     corps sont levées, et l'authentification est déclarée indéterminée
     (jamais "absente" à tort) ;
  3. aucune valeur d'en-tête d'authentification n'apparaît dans les journaux.

Les fixtures *_synthetique sont forgées (cas limite : format minimal).
"""

import os
import sys

import zeek_parser as z

ICI = os.path.dirname(__file__)
sys.path.insert(0, os.path.join(os.path.dirname(ICI), "scripts"))
import comparer_attendu_obtenu as comp  # noqa: E402

ZEEK = os.path.join(ICI, "fixtures", "zeek")
HTTP_PKG = os.path.join(ZEEK, "http.log")
HTTP_TSV = os.path.join(ZEEK, "http.tsv.log")
HTTP_STD = os.path.join(ZEEK, "http_standard.log")
SYNTH_JSON = os.path.join(ZEEK, "http_synthetique.json.log")
SYNTH_TSV = os.path.join(ZEEK, "http_synthetique.tsv.log")
ETIQUETTES = os.path.join(ICI, "fixtures", "demo-mcp.labels.csv")


def _comparer(chemin, tmp_path):
    sortie = tmp_path / "alertes.jsonl"
    rapport = z.analyser_zeek_http(chemin, chemin_log=str(sortie))
    return rapport, comp.comparer(ETIQUETTES, str(sortie))


def test_zeek_reel_avec_paquet_conforme(tmp_path):
    rapport, (lignes, conformes, _, orphelines) = _comparer(HTTP_PKG, tmp_path)
    assert rapport["paquet_zeek_mcp_sentinel"] is True
    assert rapport["serveurs_mcp_vus"] == 2
    assert (conformes, len(lignes)) == (16, 16)
    assert not orphelines


def test_zeek_reel_tsv_equivaut_json(tmp_path):
    _, (lignes, conformes, _, _) = _comparer(HTTP_TSV, tmp_path)
    assert (conformes, len(lignes)) == (16, 16)


def test_zeek_standard_sans_paquet_couverture_partielle(tmp_path):
    rapport, (lignes, conformes, _, _) = _comparer(HTTP_STD, tmp_path)
    assert rapport["auth_indeterminee"] is True
    # Seul REBINDING_DNS est décidable : jamais d'AUTH_ABSENTE ni d'inventaire.
    types = {a["type"] for a in rapport["alertes"]}
    assert types == {"REBINDING_DNS"}
    # Les 8 flux non conformes sont exactement ceux qui exigent l'auth.
    manques = {e["classe"] for e, att, obt, ok in lignes if not ok}
    assert manques == {"exposition_sans_auth"}
    assert conformes == 8


def test_aucune_valeur_d_authentification_journalisee():
    for nom in os.listdir(ZEEK):
        with open(os.path.join(ZEEK, nom), encoding="utf-8") as f:
            contenu = f.read().lower()
        assert "jeton-factice" not in contenu and "bearer" not in contenu, nom


def test_synthetique_json_et_tsv_coherents():
    rj = z.analyser_zeek_http(SYNTH_JSON)
    rt = z.analyser_zeek_http(SYNTH_TSV)
    assert [a["type"] for a in rj["alertes"]] == ["REBINDING_DNS"]
    assert "REBINDING_DNS" in [a["type"] for a in rt["alertes"]]


def test_coherence_avec_pcap_meme_capture(tmp_path):
    """PCAP et Zeek enrichi lèvent les mêmes alertes par flux."""
    import pytest
    pytest.importorskip("scapy", reason="scapy requis pour l'analyseur PCAP")
    import mcp_fingerprint as m
    pcap = os.path.join(ICI, "fixtures", "demo-mcp.pcap")
    par_flux = lambda alertes: sorted(
        (str(a["client_port"]), a["type"]) for a in alertes
        if a.get("client_port") not in (None, ""))
    a_pcap = par_flux(m.analyser_pcap(pcap)["alertes"])
    a_zeek = par_flux(z.analyser_zeek_http(HTTP_PKG)["alertes"])
    assert a_pcap == a_zeek
