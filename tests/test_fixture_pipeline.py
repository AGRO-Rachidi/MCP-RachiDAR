#!/usr/bin/env python3
"""
Tests de bout en bout de l'analyseur sur les fixtures PCAP.

Deux fixtures, deux rôles :
  - demo-mcp.pcap : capture RÉELLE du labo (vraies connexions TCP entre un
    client curl et deux cibles MCP, voir scripts/generer_trafic_demo.sh),
    accompagnée de ses étiquettes demo-mcp.labels.csv (vérité terrain par
    flux). On vérifie que chaque flux lève exactement les alertes attendues.
  - demo-mcp_synthetique.pcap : paquets forgés, conservés pour un cas limite
    précis (paquets isolés, sans poignée de main TCP), voir
    tests/fixtures/README.md.

Ces tests lisent de vrais fichiers PCAP, ils nécessitent donc scapy. S'il est
absent, ils sont ignorés proprement : la logique de détection pure est déjà
couverte sans scapy par les autres tests.
"""

import os
import sys
import pytest

pytest.importorskip("scapy", reason="scapy requis pour lire un PCAP")

import mcp_fingerprint as m  # noqa: E402

ICI = os.path.dirname(__file__)
sys.path.insert(0, os.path.join(os.path.dirname(ICI), "scripts"))
import comparer_attendu_obtenu as comp  # noqa: E402

REEL = os.path.join(ICI, "fixtures", "demo-mcp.pcap")
ETIQUETTES = os.path.join(ICI, "fixtures", "demo-mcp.labels.csv")
SYNTHETIQUE = os.path.join(ICI, "fixtures", "demo-mcp_synthetique.pcap")


def test_capture_reelle_conforme_flux_par_flux(tmp_path):
    alertes = tmp_path / "alertes.jsonl"
    rapport = m.analyser_pcap(REEL, chemin_log=str(alertes))
    # Deux serveurs : la cible vulnérable et son témoin corrigé.
    assert rapport["resume"]["serveurs_mcp_detectes"] == 2
    lignes, conformes, niveau_serveur, orphelines = comp.comparer(
        ETIQUETTES, str(alertes))
    assert len(lignes) == 16
    assert conformes == 16, [(e["scenario"], e["cible"], att, obt)
                             for e, att, obt, ok in lignes if not ok]
    assert not orphelines


def test_capture_reelle_limites_connues(tmp_path):
    """Fige les limites mises en évidence par le trafic réel (et leur
    correction quand elle existe).

    Si une évolution des règles les corrige, ce test doit être mis à jour
    consciemment (et la documentation avec), pas contourné.
    """
    alertes = tmp_path / "alertes.jsonl"
    m.analyser_pcap(REEL, chemin_log=str(alertes))
    lignes, _, niveau_serveur, _ = comp.comparer(ETIQUETTES, str(alertes))
    # 1. Nom DNS interne légitime -> REBINDING_DNS (faux positif par conception).
    benins = [obt for e, att, obt, ok in lignes if e["classe"] == "benin_host_interne"]
    assert benins and all("REBINDING_DNS" in o for o in benins)
    # 2. Seuil de fréquence : l'ancien seuil arbitraire (8 en 10 s) levait
    #    l'alerte sur cette séquence ordinaire. Depuis M4.2, le seuil calibré
    #    (18 en 10 s, scripts/calibrer_frequence.py) ne la lève plus.
    assert "FREQUENCE_ANORMALE" not in {a["type"] for a in niveau_serveur}


def test_fixture_synthetique_cas_limite():
    rapport = m.analyser_pcap(SYNTHETIQUE)
    assert rapport["resume"]["serveurs_mcp_detectes"] == 1
    types = sorted(a["type"] for a in rapport["alertes"])
    # HOTES_MULTIPLES (M4.6) : la fixture synthétique contient un Host local
    # et un Host usurpé (attacker.evil.com), soit deux identités d'hôte.
    assert types == ["AUTH_ABSENTE", "AUTH_ABSENTE", "AUTH_ABSENTE",
                     # Pentest L2 : cinq requêtes au MÊME numéro de séquence TCP, donc cinq
                     # versions contradictoires des mêmes octets. C'est désormais signalé.
                     "EVASION_SUSPECTE", "HOTES_MULTIPLES", "INVENTAIRE_OUTILS_EXPOSE",
                     "REBINDING_DNS"]
