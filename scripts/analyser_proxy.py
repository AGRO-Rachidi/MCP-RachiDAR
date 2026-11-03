#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Tableau de correspondance proxy / Zeek / PCAP sur le MÊME trafic (M8.2).

Lit les sorties de scripts/banc_proxy.sh (mesures/m8.2/) :
  - le journal du proxy (logs/mcp_access.log) -> analyzer/proxy_parser.py ;
  - pcap/tls.pcap (client -> proxy, chiffré) et pcap/clair.pcap (proxy ->
    serveur, en clair) -> sonde PCAP et Zeek avec notre paquet.
Toutes les sondes avec la MÊME politique (copie déclarant le nom public).
Chaque alerte est rattachée au scénario dont la fenêtre temporelle la contient
(scenarios.jsonl), car les ports diffèrent de part et d'autre du proxy. Les
alertes de niveau serveur (sans port client) sont comptées à part.

Prérequis : journaux Zeek de chaque pcap dans zeek/tls/ et zeek/clair/
(scripts/generer_logs_zeek.sh). Usage : python scripts/analyser_proxy.py [dossier]
"""
import json, os, sys
from datetime import datetime

RACINE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path[:0] = [os.path.join(RACINE, "analyzer")]
import mcp_fingerprint as m        # noqa: E402
import zeek_parser as z            # noqa: E402
import proxy_parser as pp          # noqa: E402
from politique import Politique    # noqa: E402

MARGE_AVANT, MARGE_APRES = 0.3, 1.0   # secondes autour de chaque scénario
ABREGE = {"AUTH_ABSENTE": "AUTH", "INVENTAIRE_OUTILS_EXPOSE": "INVENTAIRE",
          "OUTIL_NON_AUTORISE": "OUTIL", "VERSION_PROTOCOLE_OBSOLETE": "VERSION",
          "DESYNC_EN_TETE_CORPS": "DESYNC", "REBINDING_DNS": "REBINDING"}


def epoch(ts):
    if ts in (None, ""):
        return None
    try:
        return float(ts)
    except (TypeError, ValueError):
        pass
    try:
        return datetime.fromisoformat(str(ts).replace("Z", "+00:00")).timestamp()
    except ValueError:
        return None


def collecter(fn, src, pol, tmp):
    if not os.path.exists(src):
        return None
    open(tmp, "w").close()
    fn(src, chemin_log=tmp, politique=pol)
    return [json.loads(l) for l in open(tmp) if l.strip()]


def main():
    d = sys.argv[1] if len(sys.argv) > 1 else os.path.join(RACINE, "mesures", "m8.2")
    pol = Politique.charger(os.path.join(d, "politique_proxy.yml"))
    scen = [json.loads(l) for l in open(os.path.join(d, "scenarios.jsonl"))]
    tmp = os.path.join(d, ".alertes.jsonl")
    sources = {
        "Proxy (journal)": collecter(pp.analyser_journal_proxy,
                                     os.path.join(d, "logs", "mcp_access.log"), pol, tmp),
        "Zeek, segment TLS": collecter(z.analyser_zeek_http,
                                       os.path.join(d, "zeek", "tls", "http.log"), pol, tmp),
        "PCAP, segment TLS": collecter(m.analyser_pcap,
                                       os.path.join(d, "pcap", "tls.pcap"), pol, tmp),
        "Zeek, segment clair": collecter(z.analyser_zeek_http,
                                         os.path.join(d, "zeek", "clair", "http.log"), pol, tmp),
        "PCAP, segment clair": collecter(m.analyser_pcap,
                                         os.path.join(d, "pcap", "clair.pcap"), pol, tmp),
    }
    if os.path.exists(tmp):
        os.remove(tmp)

    table, niveau_serveur = {}, {}
    for nom, alertes in sources.items():
        niveau_serveur[nom] = []
        for a in alertes or []:
            if not a.get("client_port"):
                niveau_serveur[nom].append(a["type"])
                continue
            t = epoch(a.get("timestamp"))
            for s in scen:
                if t is not None and s["t_debut"] - MARGE_AVANT <= t <= s["t_fin"] + MARGE_APRES:
                    table.setdefault((s["id"], nom), set()).add(a["type"])
                    break

    noms = list(sources)
    print("| Scénario | Réponse | " + " | ".join(noms) + " |")
    print("|---|---|" + "---|" * len(noms))
    for s in scen:
        cells = []
        for n in noms:
            if sources[n] is None:
                cells.append("n/m")
            else:
                ts = table.get((s["id"], n), set())
                cells.append(", ".join(sorted(ABREGE.get(x, x) for x in ts)) or "aucune")
        rep = str(s["resultat"]).replace("ok, version ", "200 (")
        rep = rep + ")" if rep.startswith("200 (") else rep
        print(f"| {s['id']} {s['description']} | {rep} | " + " | ".join(cells) + " |")
    print()
    for n in noms:
        print(f"Niveau serveur, {n} : {', '.join(sorted(niveau_serveur[n])) or 'aucune'}")


if __name__ == "__main__":
    main()
