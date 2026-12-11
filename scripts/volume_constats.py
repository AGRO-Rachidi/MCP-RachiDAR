#!/usr/bin/env python3
"""
Volume AVANT / APRÈS la refonte des alertes (M9.7, point g).

AVANT : chaque événement brut des sondes était une alerte présentée à
l'analyste. APRÈS : seuls les constats (serveur) et les alertes client le
sont ; l'inventaire (INFO) ne l'est pas. Même code de sonde, mêmes captures :
seule la présentation change.
Jeux : corpus de développement, clients réels, test à l'aveugle, négatifs
difficiles, trafic tiers CTU (échantillon 133 Mo), et, si on les donne en
argument, des journaux d'événements bruts (démonstration continue de 30 min).
Usage : python scripts/volume_constats.py [nom=journal.jsonl ...]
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
import constats as k               # noqa: E402
import mcp_fingerprint as m        # noqa: E402
from politique import Politique    # noqa: E402

C = os.path.join(RACINE, "datasets", "mcp-rachidar-corpus-v1")
JEUX = {
    "corpus (développement)": glob.glob(os.path.join(C, "captures", "*.pcap")),
    "clients réels": glob.glob(os.path.join(C, "clients-reels", "*.pcap")),
    "test à l'aveugle": glob.glob(os.path.join(C, "test-aveugle", "*.pcap")),
    "négatifs difficiles (non MCP)": glob.glob(os.path.join(C, "negatifs-difficiles", "*.pcap")),
    "trafic tiers CTU (133 Mo)": [os.path.join(RACINE, "donnees_tierces", "ctu-normal-32",
                                               "echantillon.pcap")],
}


def ligne(nom, evenements, graphe=()):
    c = k.construire(evenements, graphe)
    n = Counter(x["categorie"] for x in c)
    vus = [x for x in c if x["categorie"] != "inventaire"]
    sev = Counter(x["severite"] for x in vus)
    print(f"| {nom} | {len(evenements)} | {n['constat']} | {n['alerte_client']} | "
          f"{len(vus)} | {n['inventaire']} | "
          f"{', '.join(f'{s} {sev[s]}' for s in ('CRITIQUE', 'HAUTE', 'MOYENNE', 'BASSE') if sev[s]) or '-'} |")


def main():
    pol = Politique.charger(os.path.join(RACINE, "policy", "mcp_autorises.yml"))
    print("| Jeu | Alertes AVANT (événements bruts) | Constats | Alertes client | "
          "Total APRÈS (présenté) | Inventaire (non présenté) | Gravités après |")
    print("|---|---|---|---|---|---|---|")
    for nom, fichiers in JEUX.items():
        ev, gr = [], []
        for f in sorted(fichiers):
            if not os.path.exists(f):
                continue
            with redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()):
                r = m.analyser_pcap(f, politique=pol)
            ev += r["alertes"]
        ligne(nom, ev, gr)
    for arg in sys.argv[1:]:
        nom, _, chemin = arg.partition("=")
        ev = [json.loads(l) for l in open(chemin, encoding="utf-8") if l.strip()]
        graphe = chemin.replace("alertes", "graphe")
        gr = ([json.loads(l) for l in open(graphe, encoding="utf-8") if l.strip()]
              if graphe != chemin and os.path.exists(graphe) else [])
        ligne(nom, ev, gr)


if __name__ == "__main__":
    main()
