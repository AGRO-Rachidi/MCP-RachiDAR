#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Analyse du banc d'evasion (M7.4) : passe les deux sondes sur les captures
produites par scripts/banc_evasion.sh et affiche, par technique, les alertes
vues par PCAP et par Zeek. Voir docs/BANC_EVASION.md.

Prerequis : avoir lance scripts/banc_evasion.sh, puis genere les journaux Zeek
(scripts/generer_logs_zeek.sh sur chaque .pcap, dossier mesures/m7.4-evasion/zeek/).
Bibliotheque standard + modules du projet uniquement.
"""
import os, sys, json
from collections import Counter

RACINE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path[:0] = [os.path.join(RACINE, "analyzer")]
import mcp_fingerprint as m        # noqa: E402
import zeek_parser as z            # noqa: E402

M = os.path.join(RACINE, "mesures", "m7.4-evasion")
TECHS = ["baseline", "gzip-body", "unicode-method", "dup-method-key", "batch",
         "chunked", "header-case", "big-body", "h2c-upgrade", "websocket-upgrade"]
TMP = os.path.join(RACINE, "mesures", "m7.4-evasion", ".tmp.jsonl")


def alertes(fn, src):
    if not os.path.exists(src):
        return "(capture absente)"
    open(TMP, "w").close()
    try:
        fn(src, chemin_log=TMP, politique=None)
    except Exception as e:
        return f"ERREUR {e}"
    c = Counter(json.loads(l)["type"] for l in open(TMP) if l.strip())
    return ", ".join(f"{k}={v}" for k, v in sorted(c.items())) or "AUCUNE"


def main():
    print(f"{'technique':20} | {'PCAP':40} | Zeek")
    print("-" * 90)
    for t in TECHS:
        p = alertes(m.analyser_pcap, os.path.join(M, f"{t}.pcap"))
        zlog = os.path.join(M, "zeek", t, "http.log")
        zk = alertes(z.analyser_zeek_http, zlog)
        print(f"{t:20} | {p:40} | {zk}")
    if os.path.exists(TMP):
        os.remove(TMP)


if __name__ == "__main__":
    main()
