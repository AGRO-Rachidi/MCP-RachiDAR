#!/usr/bin/env python3
"""
Analyse du banc M9.6 (scripts/banc_serveurs_tiers.py), serveur par serveur.

Vérité terrain : ce que le VRAI client officiel a obtenu (version négociée,
liste des outils). Pour chaque serveur, on mesure :
  - PCAP et Zeek : le serveur est-il reconnu comme MCP ? la version est-elle
    juste ? l'inventaire des outils vu sur le fil est-il complet ? quelles
    alertes ?
  - sonde active : sa classe, depuis le réseau.
Aucune politique : on mesure la reconnaissance, pas la gouvernance.
Usage : python scripts/analyser_serveurs_tiers.py mesures/m9.6
"""

import io
import json
import os
import subprocess
import sys
from collections import Counter
from contextlib import redirect_stderr, redirect_stdout

RACINE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path[:0] = [os.path.join(RACINE, "analyzer")]
import mcp_fingerprint as m   # noqa: E402
import zeek_parser as z       # noqa: E402

ABR = {"AUTH_ABSENTE": "AUTH", "INVENTAIRE_OUTILS_EXPOSE": "INVENTAIRE",
       "VERSION_PROTOCOLE_OBSOLETE": "VERSION", "REBINDING_DNS": "REBINDING",
       "DESYNC_EN_TETE_CORPS": "DESYNC", "HOTES_MULTIPLES": "HOTES", "FREQUENCE_ANORMALE": "FREQ"}


def resume_alertes(alertes):
    c = Counter(ABR.get(a["type"], a["type"]) for a in alertes)
    return ", ".join(f"{k}" for k in sorted(c)) or "aucune"


def pcap(chemin):
    with redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()):
        r = m.analyser_pcap(chemin)
    srv = r["serveurs_mcp"][0] if r["serveurs_mcp"] else {}
    return {"reconnu": bool(r["serveurs_mcp"]), "versions": srv.get("versions_protocole", []),
            "outils": len(srv.get("outils_observes", [])), "alertes": resume_alertes(r["alertes"])}


def zeek(dossier):
    # Chemin ABSOLU obligatoire : Docker prend un chemin relatif passé à -v pour
    # le NOM d'un volume et refuse (code 125). Défaut du premier passage : Zeek
    # n'avait jamais tourné, et le script l'avait affiché comme « non reconnu ».
    out = os.path.abspath(os.path.join(dossier, "zeek"))
    os.makedirs(out, exist_ok=True)
    rel = os.path.relpath(os.path.abspath(os.path.join(dossier, "pcap", "trafic.pcap")), RACINE)
    r = subprocess.run(["docker", "run", "--rm", "--user", f"{os.getuid()}:{os.getgid()}",
                        "-v", f"{RACINE}:/data:ro", "-v", f"{out}:/out", "-w", "/out",
                        "zeek/zeek:9.0.0", "zeek", "-C", "-r", f"/data/{rel}",
                        "/data/zeek-mcp-rachidar/scripts", "LogAscii::use_json=T"],
                       capture_output=True, text=True, timeout=300)
    if r.returncode != 0:
        # Un échec de l'OUTIL n'est pas un résultat de détection : on le dit.
        raise RuntimeError(f"Zeek n'a pas tourné ({r.returncode}) : {r.stderr.strip()[-200:]}")
    http = os.path.join(out, "http.log")
    if not os.path.exists(http):
        return {"reconnu": False, "alertes": "aucun HTTP vu par Zeek"}
    with redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()):
        r = z.analyser_zeek_http(http, chemin_log=None)
    return {"reconnu": r["serveurs_mcp_vus"] > 0, "alertes": resume_alertes(r["alertes"])}


def main():
    d = sys.argv[1] if len(sys.argv) > 1 else "mesures/m9.6"
    essais = [json.loads(l) for l in open(os.path.join(d, "essais.jsonl"))]
    lignes, echecs = [], []
    for e in essais:
        cl = e.get("client") or {}
        # Serveur pris en compte s'il a écouté et reçu les requêtes du client
        # officiel, même refusées (serveur protégé).
        if e.get("etape") != "terminé":
            echecs.append(e)
            continue
        dossier = os.path.join(d, e["id"])
        p, zk = pcap(os.path.join(dossier, "pcap", "trafic.pcap")), zeek(dossier)
        actif = [json.loads(l) for l in open(os.path.join(dossier, "actif.jsonl"))] \
            if os.path.exists(os.path.join(dossier, "actif.jsonl")) else []
        e.update(pcap=p, zeek=zk, actif=actif[0]["classe"] if actif else "non mesuré",
                 actif_motif=(actif[0].get("motif") if actif else ""))
        lignes.append(e)
    print("## Serveurs pilotés par le client officiel (score A)\n")
    print("| # | Paquet (version) | Téléch./mois | Licence | Écoute | Client officiel : version, outils | "
          "PCAP : reconnu, version, outils vus, alertes | Zeek : reconnu, alertes | Sonde active (réseau) |")
    print("|---|---|---|---|---|---|---|---|---|")
    for e in lignes:
        cl, p, zk = e["client"], e["pcap"], e["zeek"]
        ecoute = "toutes interfaces" if e.get("ecoute_toutes_interfaces") else "boucle locale"
        print(f"| {e['id']} | `{e['paquet']}` ({e['version']}) | {e['telechargements_mois']} | "
              f"{e['licence']} | {ecoute} | "
              f"{(str(cl.get('version')) + ', ' + str(cl.get('nb_outils'))) if cl.get('ok') else 'refusé : ' + cl.get('erreur', '?')[:40]} | "
              f"{'oui' if p['reconnu'] else '**NON**'}, {','.join(p['versions']) or '?'}, "
              f"{p['outils']}/{cl.get('nb_outils', '-')}, {p['alertes']} | "
              f"{'oui' if zk['reconnu'] else '**NON**'}, {zk['alertes']} | {e['actif']} |")
    print("\n## Essais non aboutis (publiés)\n")
    print("| # | Paquet | Étape | Cause |")
    print("|---|---|---|---|")
    for e in echecs:
        cause = e.get("echec") or (e.get("client") or {}).get("erreur", "?")
        print(f"| {e['id']} | `{e['paquet']}` ({e['version']}) | {e.get('etape')} | "
              f"{str(cause).replace('|', '/')[:180]} |")
    with open(os.path.join(d, "analyse.json"), "w") as f:
        json.dump(lignes, f, ensure_ascii=False, indent=1)


if __name__ == "__main__":
    main()
