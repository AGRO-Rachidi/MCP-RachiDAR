#!/usr/bin/env python3
"""
Non-régression de la refonte des alertes (M9.7, point h).

1. Tableau « alertes avant » -> « constats après » : chaque (type brut,
   résultat) du corpus, et ce qu'il devient (constat serveur, alerte client,
   inventaire), avec le nombre d'événements.
2. Garantie, FLUX PAR FLUX (vérité terrain : etiquettes.csv et
   test-aveugle.labels.csv) : tout flux étiqueté comme un VRAI problème (classe
   autre que « sain », alerte attendue autre que « aucune ») doit nourrir au
   moins un constat ou une alerte client. Code de sortie 1 sinon.
Les flux d'un problème que le PRINCIPE reclasse volontairement (par exemple
une requête sans jeton REFUSÉE) sont listés à part, avec la justification.
Usage : python scripts/correspondance_constats.py [--sonde zeek [--zeek-aveugle DOSSIER]]
  --sonde zeek : mêmes flux, événements de la sonde Zeek (journaux du corpus,
  datasets/.../zeek/<capture>/http.log) ; --zeek-aveugle : dossier contenant un
  sous-dossier <capture>/http.log par capture du test à l'aveugle (le corpus
  publié ne les contient pas ; ils sont produits par Zeek 9.0.0 + paquet).
"""

import csv
import io
import os
import sys
from collections import Counter, defaultdict
from contextlib import redirect_stderr, redirect_stdout

RACINE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path[:0] = [os.path.join(RACINE, "analyzer")]
import constats as k               # noqa: E402
import mcp_fingerprint as m        # noqa: E402
import zeek_parser as z            # noqa: E402
from politique import Politique    # noqa: E402

C = os.path.join(RACINE, "datasets", "mcp-sentinel-corpus-v1")


def flux_etiquetes():
    """[(capture, port_client, est_probleme, attendu, libellé)]"""
    out = []
    with open(os.path.join(C, "etiquettes.csv"), encoding="utf-8") as f:
        for l in csv.DictReader(f):
            out.append((os.path.join(C, l["capture"]), str(l["port_client"]),
                        l["classe"] != "sain" and l["alertes_attendues"] != "aucune",
                        l["alertes_attendues"], f"{l['scenario']} {l['description']}"))
    with open(os.path.join(C, "test-aveugle", "test-aveugle.labels.csv"), encoding="utf-8") as f:
        for l in csv.DictReader(f):
            for cap in ("A", "B", "C", "D"):
                pass
            out.append((None, str(l["port_client"]), l["alerte_attendue"] != "aucune",
                        l["alerte_attendue"], f"aveugle {l['scenario']}"))
    return out


def http_log(pcap, zeek_aveugle):
    """Journal Zeek correspondant à une capture du corpus, ou None."""
    nom = os.path.basename(pcap)[:-len(".pcap")]
    if "test-aveugle" in pcap:
        return os.path.join(zeek_aveugle, nom, "http.log") if zeek_aveugle else None
    if "clients-reels" in pcap:
        nom = "clients-reels-" + nom
    return os.path.join(C, "zeek", nom, "http.log")


def analyser(f, pol, sonde, zeek_aveugle):
    if sonde == "pcap":
        return m.analyser_pcap(f, politique=pol)["alertes"]
    log = http_log(f, zeek_aveugle)
    if not log or not os.path.exists(log):
        # Un journal absent n'est PAS un résultat négatif : on s'arrête.
        raise SystemExit(f"[ERREUR] journal Zeek absent pour {f} : {log}")
    return z.analyser_zeek_http(log, politique=pol)["alertes"]


def main():
    sonde = "zeek" if "--sonde" in sys.argv and sys.argv[sys.argv.index("--sonde") + 1] == "zeek" else "pcap"
    zeek_aveugle = (sys.argv[sys.argv.index("--zeek-aveugle") + 1]
                    if "--zeek-aveugle" in sys.argv else None)
    pol = Politique.charger(os.path.join(RACINE, "policy", "mcp_autorises.yml"))
    fichiers = sorted({f for f, *_ in flux_etiquetes() if f}) + \
        sorted(os.path.join(C, "test-aveugle", x) for x in os.listdir(os.path.join(C, "test-aveugle"))
               if x.endswith(".pcap"))
    evenements, par_flux = [], defaultdict(list)
    for f in fichiers:
        with redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()):
            alertes = analyser(f, pol, sonde, zeek_aveugle)
        for a in alertes:
            evenements.append(a)
            par_flux[(f if "test-aveugle" not in f else None, str(a.get("client_port")))].append(a)

    # 1. Correspondance par (type, résultat).
    corr = Counter()
    for e in evenements:
        c = k.classer(e)
        cat = k.PROBLEMES[c[0]][0] if c else "rien"
        corr[(e["type"], e.get("resultat"), cat, c[0] if c else "-", c[1] if c and c[1] else "selon preuve")] += 1
    print(f"## Alertes avant -> constats après (corpus de développement et test à l'aveugle, "
          f"avec politique, sonde {sonde.upper()})\n")
    print("| Événement brut (avant : une alerte) | Résultat | Devient | Problème | Sévérité | Nombre |")
    print("|---|---|---|---|---|---|")
    for (t, r, cat, p, s), n in sorted(corr.items(), key=lambda kv: (kv[0][0], str(kv[0][1]))):
        print(f"| {t} | {r} | {cat} | {p} | {s} | {n} |")
    sortie = k.construire(evenements)
    n = Counter(c["categorie"] for c in sortie)
    print(f"\nVolume : {len(evenements)} alertes avant ; après : {n['constat']} constat(s), "
          f"{n['alerte_client']} alerte(s) client, {n['inventaire']} entrée(s) d'inventaire.\n")

    # 2. Garantie flux par flux.
    echecs, reclasses, ok = [], [], 0
    for f, port, probleme, attendu, libelle in flux_etiquetes():
        if not probleme:
            continue
        evs = par_flux.get((f, port), [])
        cats = {(k.PROBLEMES[c[0]][0], c[0]) for c in (k.classer(e) for e in evs) if c}
        if any(cat != "inventaire" for cat, _ in cats):
            ok += 1
        elif cats:
            reclasses.append((libelle, attendu, sorted(p for _, p in cats),
                              sorted({(e["type"], e.get("resultat"), e.get("code_http")) for e in evs})))
        else:
            echecs.append((libelle, attendu))
    print("## Garantie de non-régression, flux par flux\n")
    print(f"- Flux étiquetés comme un vrai problème et toujours signalés (constat ou alerte client) : {ok}")
    print(f"- Reclassés en inventaire par le principe (à justifier) : {len(reclasses)}")
    for l, att, ps, evs in reclasses:
        print(f"  - {l} (attendu {att}) -> {ps} ; événements {evs}")
    print(f"- PERDUS (aucun événement) : {len(echecs)}")
    for l, att in echecs:
        print(f"  - {l} (attendu {att})")
    return 1 if echecs else 0


if __name__ == "__main__":
    sys.exit(main())
