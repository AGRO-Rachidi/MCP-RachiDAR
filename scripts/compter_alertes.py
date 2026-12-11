#!/usr/bin/env python3
"""
Volume et nature des alertes par jeu de données (M9.7, points a et g).

Fait passer chaque jeu dans la sonde PCAP, avec la politique du dépôt, et
compte les alertes par (type, résultat de la requête, sévérité). Sert deux
fois, à l'identique : AVANT la refonte des alertes (score A, comportement
publié) et APRÈS (score B). Le détail part en JSON pour une comparaison par
programme.
Jeux : corpus de développement, clients réels, test à l'aveugle, négatifs
difficiles (trafic NON MCP), et trafic tiers CTU (échantillon de 133 Mo).
Usage : python scripts/compter_alertes.py <sortie.json> [--sans-ctu]
"""

import glob
import io
import json
import os
import sys
from collections import Counter
from contextlib import redirect_stderr, redirect_stdout

RACINE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path[:0] = [os.path.join(RACINE, "analyzer")]
import mcp_fingerprint as m        # noqa: E402
from politique import Politique    # noqa: E402

C = os.path.join(RACINE, "datasets", "mcp-rachidar-corpus-v1")
JEUX = {
    "corpus (développement)": sorted(glob.glob(os.path.join(C, "captures", "*.pcap"))),
    "clients réels": sorted(glob.glob(os.path.join(C, "clients-reels", "*.pcap"))),
    "test à l'aveugle": sorted(glob.glob(os.path.join(C, "test-aveugle", "*.pcap"))),
    "négatifs difficiles (non MCP)": sorted(glob.glob(os.path.join(C, "negatifs-difficiles", "*.pcap"))),
    "trafic tiers CTU (échantillon 133 Mo)": [os.path.join(RACINE, "donnees_tierces",
                                                           "ctu-normal-32", "echantillon.pcap")],
}


def compter(fichiers, politique):
    par_type = Counter()
    alertes = []
    for f in fichiers:
        with redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()):
            r = m.analyser_pcap(f, politique=politique)
        for a in r["alertes"]:
            # « constat » (M9.7) si la sortie en porte : on garde la même clé.
            cle = (a.get("type"), a.get("resultat", "-"), a.get("severite"))
            par_type[cle] += 1
            alertes.append({"fichier": os.path.basename(f), "type": a.get("type"),
                            "resultat": a.get("resultat"), "severite": a.get("severite"),
                            "serveur": f"{a.get('serveur_ip')}:{a.get('serveur_port')}",
                            "client": a.get("client_ip")})
    return par_type, alertes


def main():
    sortie = sys.argv[1]
    sans_ctu = "--sans-ctu" in sys.argv
    pol = Politique.charger(os.path.join(RACINE, "policy", "mcp_autorises.yml"))
    tout = {}
    for jeu, fichiers in JEUX.items():
        if sans_ctu and "CTU" in jeu:
            continue
        fichiers = [f for f in fichiers if os.path.exists(f)]
        par_type, alertes = compter(fichiers, pol)
        tout[jeu] = {"fichiers": [os.path.basename(f) for f in fichiers], "alertes": alertes}
        print(f"\n### {jeu} : {len(fichiers)} capture(s), {sum(par_type.values())} alerte(s)\n")
        print("| Type | Résultat | Sévérité | Nombre |")
        print("|---|---|---|---|")
        for (t, r, s), n in sorted(par_type.items(), key=lambda kv: (str(kv[0][0]), str(kv[0][1]))):
            print(f"| {t} | {r} | {s} | {n} |")
    with open(sortie, "w", encoding="utf-8") as f:
        json.dump(tout, f, ensure_ascii=False, indent=1)


if __name__ == "__main__":
    main()
