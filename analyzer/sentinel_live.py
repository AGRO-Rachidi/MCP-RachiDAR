#!/usr/bin/env python3
"""
MCP-SENTINEL, Capture et analyse en continu (réponse à l'autocritique
« Les alertes sont produites par capture PCAP et non en temps réel »).

Principe : plutôt que d'analyser un PCAP figé a posteriori, on fait tourner
tcpdump en rotation (un nouveau fichier toutes les N secondes) ; ce programme
analyse chaque fichier dès qu'il est CLOS. On obtient un flux d'alertes quasi
temps réel avec les outils déjà présents sur la machine.

       python3 analyzer/sentinel_live.py --iface eth0 --purge      (SANS sudo)

Sécurité (audit du 2026-12-10, constat 6). Avant, tout le programme tournait en
root, écrivait dans /tmp/mcp-live (prévisible : un autre utilisateur pouvait y
préparer un lien symbolique) et générait un script que tcpdump exécutait.
Désormais seul tcpdump reçoit les droits de capture (« sudo tcpdump ») et les
rend aussitôt (option -Z) ; l'analyse du trafic, qui lit des données hostiles,
tourne sous le compte ordinaire, dans un dossier privé (0700), sans script généré.

Pour un déploiement SOC à plus haut débit, Zeek reste l'option recommandée
(voir docs : Zeek produit des logs continus structurés) ; ce script couvre
le besoin « temps réel » sur une machine à ressources limitées.
"""

import argparse
import glob
import os
import pwd
import shlex
import stat
import subprocess
import sys
import time
from datetime import datetime, timezone

RACINE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(RACINE, "analyzer"))


def _log(msg):
    ts = datetime.now(timezone.utc).strftime("%H:%M:%S")
    print(f"[{ts}] {msg}", file=sys.stderr, flush=True)


# ===========================================================================
# Analyse d'UN fichier pcap fraîchement clos
# ===========================================================================

def executer_handler(args):
    pcap = args.rotate_handler
    if not pcap or not os.path.exists(pcap):
        _log(f"handler : fichier introuvable {pcap!r}")
        return 1
    _log(f"rotation close -> analyse de {os.path.basename(pcap)}")

    # --- Empreinte protocolaire (nécessite scapy ; dégrade si absent) ---
    try:
        import mcp_fingerprint as fp
        try:
            from politique import Politique
            politique = Politique.charger(args.politique) if args.politique else None
            rapport = fp.analyser_pcap(pcap, chemin_log=args.logfile,
                                       chemin_graphlog=args.graphlog, politique=politique)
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
# Mode lancement : tcpdump en rotation, analyse de chaque fichier clos
# ===========================================================================

def preparer_dossier(chemin):
    """Dossier de capture privé. Refuse un lien symbolique, un dossier d'un autre
    utilisateur ou ouvert en écriture à d'autres : on y lit et on y efface des fichiers."""
    os.makedirs(chemin, mode=0o700, exist_ok=True)
    s = os.lstat(chemin)
    if not stat.S_ISDIR(s.st_mode) or s.st_uid != os.geteuid() or s.st_mode & 0o022:
        raise SystemExit(f"[ERREUR] {chemin} : il faut un vrai dossier, à vous, non modifiable "
                         "par d'autres (chmod 700). Choisissez-en un autre avec --outdir.")


def construire_commande_tcpdump(args):
    motif = os.path.join(args.outdir, "mcp-%Y%m%d-%H%M%S.pcap")
    cmd = ([] if args.sans_sudo else ["sudo"]) + [
        "tcpdump", "-i", args.iface, "-n", "-U", "-G", str(args.rotate), "-w", motif,
        "-Z", pwd.getpwuid(os.geteuid()).pw_name]
    if args.filter:
        cmd += [args.filter]
    return cmd


def analyser_dans_un_processus(args, pcap):
    """Un processus par fichier : un fichier piégé qui bloquerait l'analyse ne bloque
    que lui (délai maximal), jamais la surveillance."""
    cmd = [sys.executable, os.path.abspath(__file__), "--rotate-handler", pcap,
           "--logfile", args.logfile, "--sni-indice", args.sni_indice]
    for option, valeur in (("--graphlog", args.graphlog), ("--tls-logfile", args.tls_logfile),
                           ("--politique", args.politique)):
        if valeur:
            cmd += [option, valeur]
    if args.purge:
        cmd.append("--purge")
    try:
        return subprocess.call(cmd, timeout=max(300, 10 * args.rotate))
    except subprocess.TimeoutExpired:
        _log(f"ERREUR : analyse de {os.path.basename(pcap)} abandonnée (trop longue) ; "
             "fichier conservé pour enquête")
        return 1


def executer_lancement(args):
    cmd = construire_commande_tcpdump(args)
    if args.dry_run:                         # n'écrit rien, ne lance rien
        print(" ".join(shlex.quote(c) for c in cmd))
        return 0
    if os.geteuid() == 0:
        _log("ERREUR : lancez ce programme SANS sudo. Lui seul n'a besoin d'aucun droit : il "
             "demandera sudo pour tcpdump uniquement.")
        return 2
    try:
        import scapy.all  # noqa: F401
    except ImportError:
        # Avant, l'absence de scapy était seulement notée à chaque rotation : on croyait
        # surveiller, rien n'était analysé.
        _log("ERREUR : scapy manque, rien ne serait analysé. Installez-le : "
             "pip install -r requirements.txt")
        return 2
    preparer_dossier(args.outdir)
    faits = set(glob.glob(os.path.join(args.outdir, "mcp-*.pcap")))   # d'un lancement passé
    _log("MCP-SENTINEL live, capture en rotation (Ctrl-C pour arrêter)")
    _log(f"  interface : {args.iface}  rotation : {args.rotate}s  filtre : {args.filter!r}")
    _log(f"  alertes   : {args.logfile}")
    try:
        capture = subprocess.Popen(cmd)
    except FileNotFoundError as e:
        _log(f"ERREUR : programme introuvable : {e.filename} (installez tcpdump)")
        return 1
    arret = False
    while True:
        try:
            fini = capture.poll() is not None
            fichiers = sorted(set(glob.glob(os.path.join(args.outdir, "mcp-*.pcap"))) - faits)
            # Le plus récent est encore en cours d'écriture, sauf si tcpdump est fini.
            for pcap in fichiers if fini else fichiers[:-1]:
                faits.add(pcap)
                analyser_dans_un_processus(args, pcap)
            if fini:
                break
            time.sleep(1)
        except KeyboardInterrupt:            # tcpdump reçoit le même signal et se termine
            if not arret:
                _log("arrêt demandé : analyse des derniers fichiers...")
            arret = True
    if capture.returncode and not arret:
        _log(f"ERREUR : tcpdump s'est arrêté (code {capture.returncode}) : interface "
             f"« {args.iface} » inconnue, ou droits refusés ?")
        return 1
    return 0


# ===========================================================================

def main():
    ap = argparse.ArgumentParser(
        description="MCP-SENTINEL, capture/analyse réseau en continu")
    ap.add_argument("--iface", default="lo", help="Interface d'écoute")
    ap.add_argument("--rotate", type=int, default=30,
                    help="Durée (s) de chaque fichier avant analyse")
    ap.add_argument("--filter", default="tcp",
                    help="Filtre BPF (ex. 'tcp port 6300')")
    ap.add_argument("--outdir", default=os.path.join(RACINE, "run", "capture"),
                    help="Répertoire des PCAP temporaires")
    ap.add_argument("--logfile", default=os.path.join(RACINE, "logs", "mcp-sentinel.log"),
                    help="Alertes JSONL (lues par le tableau de bord et le SIEM)")
    ap.add_argument("-p", "--politique", default=None,
                    help="Politique déclarative (YAML) : serveurs et outils autorisés")
    ap.add_argument("--sans-sudo", action="store_true",
                    help="tcpdump a déjà le droit de capturer (setcap)")
    ap.add_argument("--graphlog", default=os.path.join(RACINE, "logs", "mcp-graph.log"),
                    help="Événements graphe JSONL")
    ap.add_argument("--tls-logfile", default=None,
                    help="Observations TLS JSONL")
    ap.add_argument("--sni-indice", default="mcp,model-context,inspector",
                    help="Sous-chaînes SNI marquant un endpoint MCP probable")
    ap.add_argument("--purge", action="store_true",
                    help="Supprime chaque PCAP après analyse (économie disque)")
    ap.add_argument("--dry-run", action="store_true",
                    help="Affiche la commande tcpdump sans l'exécuter")
    ap.add_argument("--rotate-handler", default=None,
                    help=argparse.SUPPRESS)   # usage interne
    args = ap.parse_args()

    if args.rotate_handler:
        sys.exit(executer_handler(args))
    sys.exit(executer_lancement(args))


if __name__ == "__main__":
    main()
