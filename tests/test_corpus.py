#!/usr/bin/env python3
"""
Intégrité du jeu de données public datasets/mcp-sentinel-corpus-v1.

Pourquoi : les captures existent en deux exemplaires (fixtures des tests et
corpus publié). Ce test empêche qu'ils divergent, et vérifie que les
empreintes publiées correspondent bien aux fichiers.
"""

import csv
import hashlib
import os

RACINE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
CORPUS = os.path.join(RACINE, "datasets", "mcp-sentinel-corpus-v1")
PAIRES = {"heritee-sans-etat": "demo-mcp", "heritee-session-pinot": "pinot",
          "moderne-2026-07-28": "mcp-2026"}


def _sha(chemin):
    with open(chemin, "rb") as f:
        return hashlib.sha256(f.read()).hexdigest()


def test_empreintes_publiees_valides():
    with open(os.path.join(CORPUS, "SHA256SUMS"), encoding="utf-8") as f:
        for ligne in f:
            empreinte, rel = ligne.strip().split("  ", 1)
            assert _sha(os.path.join(CORPUS, rel)) == empreinte, rel


def test_captures_identiques_aux_fixtures():
    for corpus, fixture in PAIRES.items():
        assert _sha(os.path.join(CORPUS, "captures", corpus + ".pcap")) == \
            _sha(os.path.join(RACINE, "tests", "fixtures", fixture + ".pcap")), corpus


def test_etiquettes_completes():
    with open(os.path.join(CORPUS, "etiquettes.csv"), encoding="utf-8") as f:
        lignes = list(csv.DictReader(f))
    # 48 flux : 40 (v1) + 8 de la capture Inspector (CVE-2025-49596, v1.1).
    assert len(lignes) == 48
    assert all(l["cve_ou_scenario"] and l["role_cible"] != "inconnu" for l in lignes)


def test_taille_raisonnable():
    total = sum(os.path.getsize(os.path.join(r, n))
                for r, _d, ns in os.walk(CORPUS) for n in ns)
    assert total < 20 * 1024 * 1024
