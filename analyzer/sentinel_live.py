#!/usr/bin/env python3
"""
MCP-SENTINEL — Capture et analyse en continu (réponse à l'autocritique
« Les alertes sont produites par capture PCAP et non en temps réel »).

Principe : plutôt que d'analyser un PCAP figé a posteriori, on fait tourner
tcpdump en rotation (un nouveau fichier toutes les N secondes) et, dès qu'un
fichier est CLOS, tcpdump déclenche lui-même (option -z) l'analyse de ce
fichier par ce script en mode « handler ». On obtient un flux d'alertes
quasi temps réel avec les outils déjà présents sur la machine, sans
dépendance lourde, et sans changer la méthodologie PCAP du projet.

Deux modes :

  1. Lancement (par défaut) : construit et exécute la commande tcpdump.
       sudo python3 analyzer/sentinel_live.py \\
           --iface lo --rotate 30 --filter 'tcp' \\
           --outdir /tmp/mcp-live \\
           --logfile logs/mcp-sentinel.log \\
           --graphlog logs/mcp-graph.log \\
           --tls-logfile logs/mcp-tls.log

  2. Handler (appelé automatiquement par tcpdump -z, pas à la main) :
       python3 analyzer/sentinel_live.py --rotate-handler <fichier.pcap> ...

Pour un déploiement SOC à plus haut débit, Zeek reste l'option recommandée
(voir docs : Zeek produit des logs continus structurés) ; ce script couvre
le besoin « temps réel » sur une machine à ressources limitées.
"""

import os
import sys
import json
import shlex
import argparse
import subprocess
from datetime import datetime, timezone

RACINE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(RACINE, "analyzer"))


def _log(msg):
    ts = datetime.now(timezone.utc).strftime("%H:%M:%S")
    print(f"[{ts}] {msg}", file=sys.stderr, flush=True)


# ===========================================================================
# Mode handler : analyse d'UN fichier pcap fraîchement clos par tcpdump
# ===========================================================================

def executer_handler(args):
    pcap = args.rotate_handler
    if not pcap or not os.path.exists(pcap):
        _log(f"handler : fichier introuvable {pcap!r}")
        return 1
    _log(f"rotation close -> analyse de {os.path.basename(pcap)}")

    # --- Empreinte protocolaire (nécessite scapy ; dégrade si absent) ---
    try:
        import mcp_fingerprint_v3 as fp
        try:
            rapport = fp.analyser_pcap(pcap, chemin_log=args.logfile,
                                       chemin_graphlog=args.graphlog)
            r = rapport["resume"]
            _log(f"  fingerprint : {r['serveurs_mcp_detectes']} serveur(s), "
                 f"{r['alertes_totales']} alerte(s)")
        except SystemExit:
            # analyser_pcap sort si scapy manque : on continue sur le TLS
            _log("  fingerprint ignoré (scapy indisponible)")
    except ImportError:
        _log("  fingerprint ignoré (module introuvable)")

    # --- Métadonnées TLS (pur Python, toujours disponible) ---
    try:
        import tls_metadata as tls
        indices = [s.strip() for s in args.sni_indice.split(",") if s.strip()]
        ev = tls.analyser_tls(pcap, chemin_log=args.tls_logfile,
                              indices_sni=indices)
        if ev:
            _log(f"  TLS : {len(ev)} ClientHello, "
                 f"{sum(1 for e in ev if e['mcp_probable_par_sni'])} "
                 f"endpoint(s) MCP probable(s)")
    except ValueError as e:
        _log(f"  TLS ignoré : {e}")

    if args.purge:
        try:
            os.remove(pcap)
        except OSError:
            pass
    return 0


# ===========================================================================
# Mode lancement : construit la commande tcpdump en rotation
# ===========================================================================

def ecrire_wrapper_rotation(args):
    """Génère le script que tcpdump -z appellera avec le pcap en argument.

    tcpdump -z n'exécute qu'UN seul programme et lui passe le nom du fichier
    comme unique argument (pas d'arguments supplémentaires, pas de shell).
    On matérialise donc nos options figées dans un petit wrapper, et seul
    "$1" (le pcap clos) varie à chaque rotation.
    """
    handler = [sys.executable, os.path.abspath(__file__), "--rotate-handler"]
    options = []
    for opt, val in [("--logfile", args.logfile),
                     ("--graphlog", args.graphlog),
                     ("--tls-logfile", args.tls_logfile),
                     ("--sni-indice", args.sni_indice)]:
        if val:
            options += [opt, str(val)]
    if args.purge:
        options += ["--purge"]

    ligne = " ".join(shlex.quote(x) for x in handler) \
        + " \"$1\" " + " ".join(shlex.quote(x) for x in options)
    chemin = os.path.join(args.outdir, ".mcp_rotate_handler.sh")
    with open(chemin, "w", encoding="utf-8") as f:
        f.write("#!/bin/sh\n# Généré par sentinel_live.py — appelé par tcpdump -z\n")
        f.write(ligne + "\n")
    os.chmod(chemin, 0o755)
    return chemin


def construire_commande_tcpdump(args):
    os.makedirs(args.outdir, exist_ok=True)
    motif = os.path.join(args.outdir, "mcp-%Y%m%d-%H%M%S.pcap")
    wrapper = ecrire_wrapper_rotation(args)

    cmd = ["tcpdump", "-i", args.iface, "-n", "-U",
           "-G", str(args.rotate), "-w", motif,
           "-z", wrapper]
    if args.filter:
        cmd += [args.filter]
    return cmd


def executer_lancement(args):
    cmd = construire_commande_tcpdump(args)
    _log("MCP-SENTINEL live — capture en rotation")
    _log(f"  interface : {args.iface}  rotation : {args.rotate}s  "
         f"filtre : {args.filter!r}")
    _log(f"  sorties   : alertes={args.logfile} tls={args.tls_logfile}")
    _log("  commande  : " + " ".join(shlex.quote(c) for c in cmd))
    if args.dry_run:
        print(" ".join(shlex.quote(c) for c in cmd))
        return 0
    try:
        return subprocess.call(cmd)
    except KeyboardInterrupt:
        _log("arrêt demandé (Ctrl-C)")
        return 0
    except FileNotFoundError:
        _log("ERREUR : tcpdump introuvable (apt install tcpdump)")
        return 1


# ===========================================================================

def main():
    ap = argparse.ArgumentParser(
        description="MCP-SENTINEL — capture/analyse réseau en continu")
    ap.add_argument("--iface", default="lo", help="Interface d'écoute")
    ap.add_argument("--rotate", type=int, default=30,
                    help="Durée (s) de chaque fichier avant analyse")
    ap.add_argument("--filter", default="tcp",
                    help="Filtre BPF (ex. 'tcp port 6300')")
    ap.add_argument("--outdir", default="/tmp/mcp-live",
                    help="Répertoire des PCAP temporaires")
    ap.add_argument("--logfile", default=None, help="Alertes JSONL (Wazuh)")
    ap.add_argument("--graphlog", default=None, help="Événements graphe JSONL")
    ap.add_argument("--tls-logfile", default=None,
                    help="Observations TLS JSONL")
    ap.add_argument("--sni-indice", default="mcp,model-context,inspector",
                    help="Sous-chaînes SNI marquant un endpoint MCP probable")
    ap.add_argument("--purge", action="store_true",
                    help="Supprime chaque PCAP après analyse (économie disque)")
    ap.add_argument("--dry-run", action="store_true",
                    help="Affiche la commande tcpdump sans l'exécuter")
    ap.add_argument("--rotate-handler", default=None,
                    help=argparse.SUPPRESS)   # usage interne tcpdump -z
    args = ap.parse_args()

    if args.rotate_handler:
        sys.exit(executer_handler(args))
    sys.exit(executer_lancement(args))


if __name__ == "__main__":
    main()
