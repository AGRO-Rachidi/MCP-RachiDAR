#!/usr/bin/env python3
"""
MCP-RachiDAR : distribution des alertes du corpus public par type, sévérité
et résultat de la requête (ACCEPTE, REJETE, INCONNU).

Pourquoi : mesurer l'effet d'un changement des règles de sévérité (M4.1)
en comparant la sortie avant et après, sur exactement les mêmes captures.

Usage : python3 scripts/distribution_severites.py [--politique] > sortie.txt
"""

import os
import sys
import tempfile
import json
from collections import Counter

RACINE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path[:0] = [os.path.join(RACINE, "analyzer")]
import mcp_fingerprint as m   # noqa: E402
from politique import Politique  # noqa: E402

CORPUS = os.path.join(RACINE, "datasets", "mcp-rachidar-corpus-v1", "captures")


def main():
    pol = (Politique.charger(os.path.join(RACINE, "policy", "mcp_autorises.yml"))
           if "--politique" in sys.argv else None)
    compte = Counter()
    for nom in sorted(os.listdir(CORPUS)):
        sortie = tempfile.mktemp(suffix=".jsonl")
        m.analyser_pcap(os.path.join(CORPUS, nom), chemin_log=sortie, politique=pol)
        with open(sortie, encoding="utf-8") as f:
            for ligne in f:
                a = json.loads(ligne)
                compte[(nom[:-5], a["type"], a.get("resultat", "-"), a["severite"])] += 1
    print("| Capture | Type | Résultat | Sévérité | Nombre |")
    print("|---------|------|----------|----------|--------|")
    for (c, t, r, s), n in sorted(compte.items()):
        print(f"| {c} | {t} | {r} | {s} | {n} |")


if __name__ == "__main__":
    main()
