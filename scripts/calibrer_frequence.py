#!/usr/bin/env python3
"""
MCP-SENTINEL : calibration du seuil de FREQUENCE_ANORMALE sur les séquences
réelles d'agent du corpus (M4.2).

Pourquoi : le seuil d'origine (8 appels en 10 s) était arbitraire et levait
l'alerte sur des séquences ordinaires d'agent (tests/fixtures/README.md). On
le dérive ici de mesures, avec une méthode explicite et rejouable.

Méthode :
  1. Pour chaque séquence (couple client, serveur) de chaque capture du
     corpus, et pour chaque fenêtre W, on mesure le nombre MAXIMAL de
     requêtes MCP tombant dans une même fenêtre glissante de W secondes.
  2. On prend le percentile P de ces maxima (P = 100 par défaut : le pire
     cas observé, car l'échantillon est petit).
  3. Seuil = plafond(percentile x marge), marge = 2 par défaut : un agent
     légitime deux fois plus rapide que le plus rapide observé ne doit pas
     déclencher l'alerte.

AVERTISSEMENT : calibration de LABORATOIRE (requêtes envoyées par nos
scripts, peu de séquences). À remplacer par une baseline sur trafic consenti
(docs/PROTOCOLE_TRAFIC_CONSENTI.md).

Usage : python3 scripts/calibrer_frequence.py [--marge 2] [--percentile 100]
"""

import argparse
import math
import os
import sys
from collections import defaultdict

RACINE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path[:0] = [os.path.join(RACINE, "analyzer")]
from mcp_common import (MCP_METHODS, reassembler_flux,    # noqa: E402
                        decouper_messages_http, extraire_json_rpc)

CORPUS = os.path.join(RACINE, "datasets", "mcp-sentinel-corpus-v1", "captures")
FENETRES = (1, 10, 60)


def sequences(chemin_pcap):
    """{(ip_client, ip_serveur, port_serveur): [horodatages des requêtes MCP]}"""
    from scapy.all import PcapReader, TCP, IP
    segments = defaultdict(list)
    with PcapReader(chemin_pcap) as lecteur:
        for p in lecteur:
            if p.haslayer(IP) and p.haslayer(TCP) and bytes(p[TCP].payload):
                cle = (p[IP].src, p[TCP].sport, p[IP].dst, p[TCP].dport)
                segments[cle].append((p[TCP].seq, float(p.time), bytes(p[TCP].payload)))
    seqs = defaultdict(list)
    for (ip_c, _pc, ip_s, port_s), segs in segments.items():
        flux, reperes = reassembler_flux(segs)
        for m in decouper_messages_http(flux):
            if m["premiere_ligne"].startswith("HTTP/"):
                continue
            rpc = extraire_json_rpc(m["corps"])
            if rpc and rpc.get("method") in MCP_METHODS:
                ts = max(t for pos, t in reperes if pos <= m["position"])
                seqs[(ip_c, ip_s, port_s)].append(ts)
    return seqs


def max_dans_fenetre(horodatages, fenetre):
    h = sorted(horodatages)
    return max(sum(1 for t2 in h[i:] if t2 - t <= fenetre) for i, t in enumerate(h))


def percentile(valeurs, p):
    v = sorted(valeurs)
    rang = max(0, math.ceil(p / 100 * len(v)) - 1)
    return v[rang]


def main():
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[1])
    ap.add_argument("--marge", type=float, default=2.0)
    ap.add_argument("--percentile", type=float, default=100.0)
    args = ap.parse_args()

    maxima = defaultdict(list)
    nb = 0
    for nom in sorted(os.listdir(CORPUS)):
        for cle, h in sequences(os.path.join(CORPUS, nom)).items():
            nb += 1
            for w in FENETRES:
                maxima[w].append(max_dans_fenetre(h, w))
    print(f"Séquences (client, serveur) mesurées : {nb}")
    print("| Fenêtre (s) | Maxima observés | Percentile | Seuil recommandé |")
    print("|-------------|-----------------|------------|------------------|")
    for w in FENETRES:
        p = percentile(maxima[w], args.percentile)
        seuil = math.ceil(p * args.marge)
        print(f"| {w} | {sorted(maxima[w])} | P{args.percentile:g} = {p} | "
              f"{seuil} (marge x{args.marge:g}) |")


if __name__ == "__main__":
    main()
