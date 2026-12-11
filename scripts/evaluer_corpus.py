#!/usr/bin/env python3
"""
MCP-RachiDAR : validation fonctionnelle des deux sondes sur le corpus public
datasets/mcp-rachidar-corpus-v1 (PCAP et Zeek, sans et avec politique).

Pourquoi : les chiffres publiés dans la fiche technique doivent pouvoir être
recalculés par n'importe qui, en une commande, à partir des fichiers publiés.
Ce sont des chiffres de CONFORMITÉ aux règles sur du trafic de laboratoire,
pas des performances (voir DATASHEET.md, rubrique 5).

Usage : python3 scripts/evaluer_corpus.py
"""

import csv
import os
import sys
import tempfile

RACINE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path[:0] = [os.path.join(RACINE, "analyzer"), os.path.join(RACINE, "scripts")]

import comparer_attendu_obtenu as comp  # noqa: E402
import mcp_fingerprint as m              # noqa: E402
import zeek_parser as z                  # noqa: E402
from politique import Politique          # noqa: E402

CORPUS = os.path.join(RACINE, "datasets", "mcp-rachidar-corpus-v1")


def etiquettes_par_capture():
    """Découpe etiquettes.csv en un fichier temporaire par capture."""
    par_capture = {}
    with open(os.path.join(CORPUS, "etiquettes.csv"), encoding="utf-8") as f:
        lecteur = csv.DictReader(f)
        for l in lecteur:
            nom = os.path.basename(l["capture"])[:-5]
            par_capture.setdefault(nom, []).append(l)
        champs = lecteur.fieldnames
    fichiers = {}
    for nom, lignes in par_capture.items():
        chemin = tempfile.mktemp(suffix=".csv")
        with open(chemin, "w", encoding="utf-8", newline="") as f:
            w = csv.DictWriter(f, fieldnames=champs)
            w.writeheader()
            w.writerows(lignes)
        fichiers[nom] = chemin
    return fichiers


def main():
    politique = Politique.charger(os.path.join(RACINE, "policy", "mcp_autorises.yml"))
    totaux = {}
    print("| Capture | Sonde | Politique | Conformes |")
    print("|---------|-------|-----------|-----------|")
    for nom, etiq in sorted(etiquettes_par_capture().items()):
        for sonde in ("PCAP", "Zeek"):
            for pol in (None, politique):
                sortie = tempfile.mktemp(suffix=".jsonl")
                open(sortie, "w").close()
                if sonde == "PCAP":
                    m.analyser_pcap(os.path.join(CORPUS, "captures", nom + ".pcap"),
                                    chemin_log=sortie, politique=pol)
                else:
                    z.analyser_zeek_http(os.path.join(CORPUS, "zeek", nom, "http.log"),
                                         chemin_log=sortie, politique=pol)
                lignes, ok, _, _ = comp.comparer(etiq, sortie, avec_politique=pol is not None)
                cle = (sonde, "avec" if pol else "sans")
                t = totaux.setdefault(cle, [0, 0])
                t[0] += ok
                t[1] += len(lignes)
                print(f"| {nom} | {sonde} | {cle[1]} | {ok}/{len(lignes)} |")
    print()
    for (sonde, pol), (ok, n) in sorted(totaux.items()):
        print(f"Total {sonde} {pol} politique : {ok}/{n}")


if __name__ == "__main__":
    main()
