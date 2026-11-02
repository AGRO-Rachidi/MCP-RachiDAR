#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Analyse du banc d'evasion (M7.4, etendue en mission 7-bis).

Passe les deux sondes sur les captures de scripts/banc_evasion.sh.

- Dossier a plat (M7.4 : <dossier>/<technique>.pcap) : affiche les alertes par
  technique, comme en M7.4.
- Dossier par famille (7B.2 : <dossier>/<famille>/<technique>.pcap) : table
  technique x famille x sonde, avec UN critere de detection par famille :
    liste  -> INVENTAIRE_OUTILS_EXPOSE (tools/list vu comme tel) ;
    appel  -> OUTIL_NON_AUTORISE (nom de l'outil extrait et refuse) ;
    desync -> DESYNC_EN_TETE_CORPS (en-tete contre corps).
  Toutes les mesures se font AVEC la politique (necessaire pour OUTIL_NON_AUTORISE).

Prerequis : journaux Zeek generes par scripts/generer_logs_zeek.sh dans
<dossier>/zeek/<technique>/ (a plat) ou <dossier>/zeek/<famille>/<technique>/.
Usage : python scripts/analyser_evasion.py [dossier] [--md]
"""
import os, sys, json
from collections import Counter

RACINE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path[:0] = [os.path.join(RACINE, "analyzer")]
import mcp_fingerprint as m        # noqa: E402
import zeek_parser as z            # noqa: E402
from politique import Politique    # noqa: E402

TECHS = ["baseline", "gzip-body", "unicode-method", "slash-echappe",
         "dup-method-key", "batch", "chunked", "header-case", "big-body",
         "big-body-params", "h2c-upgrade", "websocket-upgrade"]
CRITERE = {"liste": "INVENTAIRE_OUTILS_EXPOSE",
           "appel": "OUTIL_NON_AUTORISE",
           "desync": "DESYNC_EN_TETE_CORPS"}


def compter(fn, src, politique, tmp):
    if not os.path.exists(src):
        return None
    open(tmp, "w").close()
    try:
        fn(src, chemin_log=tmp, politique=politique)
    except Exception as e:
        return {"ERREUR": str(e)}
    return Counter(json.loads(l)["type"] for l in open(tmp) if l.strip())


def mode_a_plat(M, tmp):
    print(f"{'technique':20} | {'PCAP':40} | Zeek")
    print("-" * 90)
    for t in TECHS:
        def txt(c):
            if c is None:
                return "(capture absente)"
            return ", ".join(f"{k}={v}" for k, v in sorted(c.items())) or "AUCUNE"
        p = compter(m.analyser_pcap, os.path.join(M, f"{t}.pcap"), None, tmp)
        zk = compter(z.analyser_zeek_http,
                     os.path.join(M, "zeek", t, "http.log"), None, tmp)
        print(f"{t:20} | {txt(p):40} | {txt(zk)}")


def mode_familles(M, tmp, md):
    pol = Politique.charger(os.path.join(RACINE, "policy", "mcp_autorises.yml"))
    familles = [f for f in CRITERE if os.path.isdir(os.path.join(M, f))]
    res = {}
    for f in familles:
        for t in TECHS:
            p = compter(m.analyser_pcap, os.path.join(M, f, f"{t}.pcap"), pol, tmp)
            zk = compter(z.analyser_zeek_http,
                         os.path.join(M, "zeek", f, t, "http.log"), pol, tmp)
            res[(f, t)] = (p, zk)

    def case(c, crit):
        if c is None:
            return "n/m"           # non mesure (capture absente)
        if crit in c:
            return "✓"
        return "✗ (MCP vu)" if "AUTH_ABSENTE" in c else "✗"

    entete = "| Technique | " + " | ".join(
        f"{f} : PCAP | {f} : Zeek" for f in familles) + " |"
    print(entete)
    print("|" + "---|" * (1 + 2 * len(familles)))
    for t in TECHS:
        cells = []
        for f in familles:
            p, zk = res[(f, t)]
            cells += [case(p, CRITERE[f]), case(zk, CRITERE[f])]
        print(f"| {t} | " + " | ".join(cells) + " |")
    print()
    for f in familles:
        np = sum(1 for t in TECHS if res[(f, t)][0] and CRITERE[f] in res[(f, t)][0])
        nz = sum(1 for t in TECHS if res[(f, t)][1] and CRITERE[f] in res[(f, t)][1])
        print(f"{f} ({CRITERE[f]}) : PCAP {np}/{len(TECHS)}, Zeek {nz}/{len(TECHS)}")
    if not md:
        print("\nDetail (alertes, avec politique) :")
        for (f, t), (p, zk) in res.items():
            print(f"  {f:6} {t:18} PCAP={dict(p or {})}  Zeek={dict(zk or {})}")


def main():
    args = [a for a in sys.argv[1:] if not a.startswith("--")]
    M = os.path.join(RACINE, args[0]) if args else os.path.join(
        RACINE, "mesures", "m7.4-evasion")
    tmp = os.path.join(M, ".tmp.jsonl")
    if any(os.path.isdir(os.path.join(M, f)) for f in CRITERE):
        mode_familles(M, tmp, "--md" in sys.argv)
    else:
        mode_a_plat(M, tmp)
    if os.path.exists(tmp):
        os.remove(tmp)


if __name__ == "__main__":
    main()
