#!/usr/bin/env python3
"""
MCP-RachiDAR, Capture et analyse en continu (réponse à l'autocritique
« Les alertes sont produites par capture PCAP et non en temps réel »).

Principe : plutôt que d'analyser un PCAP figé a posteriori, on fait tourner
tcpdump en rotation (un nouveau fichier toutes les N secondes) ; ce programme
analyse chaque fichier dès qu'il est CLOS. On obtient un flux d'alertes quasi
temps réel avec les outils déjà présents sur la machine.

       python3 analyzer/rachidar_live.py --iface eth0 --purge      (SANS sudo)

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
import hashlib
import json
import os
import pwd
import shlex
import shutil
import signal
import stat
import struct
import subprocess
import sys
import tempfile
import time
from datetime import datetime, timezone

RACINE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(RACINE, "analyzer"))


def _log(msg):
    ts = datetime.now(timezone.utc).strftime("%H:%M:%S")
    print(f"[{ts}] {msg}", file=sys.stderr, flush=True)


# ===========================================================================
# Fenêtre glissante (rapport humain de la mission 11, H8)
# ===========================================================================
# Avant, chaque fichier de 30 s était analysé SEUL : une rafale coupée en deux passait sous
# le seuil, et une réponse arrivée dans le fichier suivant laissait la requête « sans
# réponse ». Image : lire un roman page par page en oubliant la précédente, et manquer les
# phrases à cheval. Ici, on relit toujours la page précédente AVEC la nouvelle, et on
# n'écrit que ce qui n'avait pas encore été dit.
# Prix : chaque paquet est analysé deux fois. Limite : ce qui s'étale sur plus de deux
# fichiers (réponse retenue plus longtemps que la durée de rotation) reste coupé.

ENTETE_PCAP = 24                  # taille de l'en-tête d'un fichier pcap classique
MAGIQUES = (b"\xd4\xc3\xb2\xa1", b"\xa1\xb2\xc3\xd4", b"\x4d\x3c\xb2\xa1", b"\xa1\xb2\x3c\x4d")


def coller(precedent, courant, dossier):
    """Fichier temporaire « précédent + courant », ou None si les deux ne vont pas ensemble."""
    try:
        with open(precedent, "rb") as a, open(courant, "rb") as b:
            ea, eb = a.read(ENTETE_PCAP), b.read(ENTETE_PCAP)
            # Même format et même type de liaison (4 derniers octets) : sinon, mal lu.
            if len(ea) < ENTETE_PCAP or ea[:4] not in MAGIQUES or ea[:4] != eb[:4] or ea[20:] != eb[20:]:
                return None
            fd, chemin = tempfile.mkstemp(prefix="fenetre-", suffix=".tmp", dir=dossier)
            with os.fdopen(fd, "wb") as c:
                c.write(ea)
                shutil.copyfileobj(a, c)
                shutil.copyfileobj(b, c)
            return chemin
    except OSError:
        return None


def debut_capture(chemin):
    """Instant du premier paquet d'un fichier pcap, ou None."""
    try:
        with open(chemin, "rb") as f:
            tete = f.read(ENTETE_PCAP + 8)
    except OSError:
        return None
    if len(tete) < ENTETE_PCAP + 8 or tete[:4] not in MAGIQUES:
        return None
    ordre = "<" if tete[:4] in (MAGIQUES[0], MAGIQUES[2]) else ">"
    s, fraction = struct.unpack(ordre + "II", tete[ENTETE_PCAP:])
    return s + fraction / (1e6 if tete[:4] in MAGIQUES[:2] else 1e9)


def _cle(e):
    """Ce qui identifie un événement d'une analyse à l'autre. « detail » et l'agent n'en
    font pas partie : ils dépendent de ce que la fenêtre contenait avant."""
    noms = ["type", "evenement", "timestamp", "client_ip", "client_port", "serveur_ip", "serveur_port",
            "methode", "outil", "nom", "description", "empreinte_outils", "derniere_observation"]
    if e.get("evenement") == "AGENT_CONNECTE":
        noms.append("agent_id")
    return hashlib.sha256(json.dumps([e.get(n) for n in noms], default=str).encode()).hexdigest()[:24]


def trier_nouveaux(evenements, vus):
    """(événements à écrire, mémoire pour la fenêtre suivante).

    Un événement déjà écrit ne l'est de nouveau que s'il a enfin une réponse : il était
    INCONNU, il devient ACCEPTE ou refusé."""
    rang, memoire, nouveaux = {}, {}, []
    for e in evenements:
        k = _cle(e)
        rang[k] = rang.get(k, 0) + 1         # deux requêtes identiques dans la même seconde
        k = f"{k}#{rang[k]}"
        resultat = e.get("resultat") or ""
        memoire[k] = resultat
        if k not in vus or (vus[k] == "INCONNU" and resultat not in ("", "INCONNU")):
            nouveaux.append(e)
    return nouveaux, memoire


def _lire_jsonl(chemin):
    try:
        with open(chemin, encoding="utf-8") as f:
            return [json.loads(ligne) for ligne in f if ligne.strip()]
    except OSError:
        return []


def analyser_fenetre(fp, pcap, precedent, dossier, logfile, graphlog, politique):
    """Analyse précédent + courant ; n'ajoute aux journaux que le nouveau."""
    from mcp_common import ecrire_jsonl
    memo = os.path.join(dossier, "fenetre.json")
    try:
        with open(memo, encoding="utf-8") as f:
            vus = json.load(f)
        vus = vus if isinstance(vus, dict) else {}
    except (OSError, ValueError):
        vus = {}
    colle = coller(precedent, pcap, dossier) if precedent else None
    with tempfile.TemporaryDirectory(prefix="analyse-", dir=dossier) as tmp:
        try:
            alertes, graphe = os.path.join(tmp, "alertes"), os.path.join(tmp, "graphe")
            debut = debut_capture(pcap) if colle else None
            rapport = fp.analyser_pcap(
                colle or pcap, chemin_log=alertes, chemin_graphlog=graphe, politique=politique,
                # Un millième de marge : l'arrondi ne doit pas écarter le premier paquet.
                fenetre=(os.path.basename(pcap), debut - 0.001) if debut else None)
            memoire, ecrites = {}, 0
            for source, cible in ((alertes, logfile), (graphe, graphlog)):
                nouveaux, m = trier_nouveaux(_lire_jsonl(source), vus)
                memoire.update(m)
                for e in nouveaux:
                    ecrire_jsonl(e, cible)
                ecrites += len(nouveaux) if source == alertes else 0
        finally:
            if colle:
                os.remove(colle)
    with open(memo, "w", encoding="utf-8") as f:
        json.dump(memoire, f)
    return rapport, ecrites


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
            rapport, ecrites = analyser_fenetre(fp, pcap, args.precedent, os.path.dirname(pcap) or ".",
                                                args.logfile, args.graphlog, politique)
            _log(f"  fingerprint : {rapport['resume']['serveurs_mcp_detectes']} serveur(s), "
                 f"{ecrites} alerte(s) nouvelle(s)")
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

    # Le fichier courant sera relu avec le suivant : on n'efface que le précédent, devenu
    # inutile. Le dernier est effacé à l'arrêt.
    if args.purge and args.precedent:
        effacer(args.precedent)
    return 0


def effacer(chemin):
    try:
        os.remove(chemin)
    except OSError:
        pass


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
    # pkexec : la fenêtre de mot de passe du SYSTÈME, quand la demande vient de la page.
    # Comme avec sudo, l'outil ne voit jamais ce mot de passe.
    cmd = ([] if args.sans_sudo else ["pkexec" if getattr(args, "pkexec", False) else "sudo"]) + [
        "tcpdump", "-i", args.iface, "-n", "-U", "-G", str(args.rotate), "-w", motif,
        "-Z", pwd.getpwuid(os.geteuid()).pw_name]
    if args.filter:
        cmd += [args.filter]
    return cmd


def analyser_dans_un_processus(args, pcap, precedent=None):
    """Un processus par fichier : un fichier piégé qui bloquerait l'analyse ne bloque
    que lui (délai maximal), jamais la surveillance."""
    cmd = [sys.executable, os.path.abspath(__file__), "--rotate-handler", pcap,
           "--logfile", args.logfile, "--sni-indice", args.sni_indice]
    for option, valeur in (("--graphlog", args.graphlog), ("--tls-logfile", args.tls_logfile),
                           ("--politique", args.politique), ("--precedent", precedent)):
        if valeur:
            cmd += [option, valeur]
    if args.purge:
        cmd.append("--purge")
    try:
        # Groupe à part : le Ctrl-C du terminal ne doit pas couper une analyse en cours.
        return subprocess.call(cmd, timeout=max(300, 10 * args.rotate), start_new_session=True)
    except subprocess.TimeoutExpired:
        _log(f"ERREUR : analyse de {os.path.basename(pcap)} abandonnée (trop longue) ; "
             "fichier conservé pour enquête")
        for reste in glob.glob(os.path.join(args.outdir, "fenetre-*.tmp")):
            effacer(reste)                       # copie de travail : le fichier d'origine reste
        # Pentest L13 : un message à l'écran ne suffit pas. Noyer la sonde sous le trafic
        # cachait une attaque ; l'angle mort devient un constat, donc une alerte du SIEM.
        from mcp_common import ecrire_jsonl
        ecrire_jsonl({"timestamp": datetime.now(timezone.utc).isoformat(), "source": "mcp-rachidar",
                      "type": "FENETRE_NON_ANALYSEE", "cve": None, "severite": "HAUTE",
                      "resultat": "INCONNU", "nom": "cette sonde",
                      "detail": f"{os.path.basename(pcap)} : trop de trafic pour être analysé à temps ; "
                                "ce qui s'est passé pendant cette période est inconnu"}, args.logfile)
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
    _log("MCP-RachiDAR live, capture en rotation (Ctrl-C pour arrêter)")
    _log(f"  interface : {args.iface}  rotation : {args.rotate}s  filtre : {args.filter!r}")
    _log(f"  alertes   : {args.logfile}")
    try:
        capture = subprocess.Popen(cmd)
    except FileNotFoundError as e:
        _log(f"ERREUR : programme introuvable : {e.filename} (installez tcpdump)")
        return 1
    precedent, arret = None, False

    def demander_l_arret(_n, _f):
        """Ctrl-C, ou bouton « Arrêter ». Un simple drapeau : avant, l'interruption tombait au
        milieu d'une analyse et le fichier en cours était perdu sans un mot."""
        nonlocal arret
        if not arret:
            _log("arrêt demandé : analyse des derniers fichiers...")
        arret = True
        try:                             # lancé par la page : pas de terminal pour le prévenir
            capture.send_signal(signal.SIGINT)
        except OSError:
            pass                         # « sudo » appartient à root ; Ctrl-C l'a déjà prévenu

    ancien = signal.signal(signal.SIGINT, demander_l_arret)
    effacer(os.path.join(args.outdir, "fenetre.json"))      # mémoire d'un lancement passé
    try:
        while True:
            fini = capture.poll() is not None
            fichiers = sorted(set(glob.glob(os.path.join(args.outdir, "mcp-*.pcap"))) - faits)
            # Le plus récent est encore en cours d'écriture, sauf si tcpdump est fini.
            for pcap in fichiers if fini else fichiers[:-1]:
                faits.add(pcap)
                # Après un échec, le fichier est gardé pour enquête et on repart sans lui :
                # le recoller au suivant ferait échouer celui-ci aussi.
                code = analyser_dans_un_processus(args, pcap, precedent)
                precedent = pcap if code == 0 else None
            if fini:
                break
            time.sleep(1)
    finally:
        signal.signal(signal.SIGINT, ancien)
    if args.purge and precedent:
        effacer(precedent)
    if getattr(args, "pkexec", False) and capture.returncode in (126, 127):
        _log("ERREUR : la permission de capturer n'a pas été donnée. Rien n'a été capturé.")
        return 1
    if capture.returncode and not arret:
        _log(f"ERREUR : tcpdump s'est arrêté (code {capture.returncode}) : interface "
             f"« {args.iface} » inconnue, ou droits refusés ?")
        return 1
    return 0


# ===========================================================================

def main():
    os.umask(0o077)      # fichiers produits lisibles par leur seul propriétaire (L18)
    ap = argparse.ArgumentParser(
        description="MCP-RachiDAR, capture/analyse réseau en continu")
    ap.add_argument("--iface", default="lo", help="Interface d'écoute")
    ap.add_argument("--rotate", type=int, default=30,
                    help="Durée (s) de chaque fichier avant analyse")
    ap.add_argument("--filter", default="tcp",
                    help="Filtre BPF (ex. 'tcp port 6300')")
    ap.add_argument("--outdir", default=os.path.join(RACINE, "run", "capture"),
                    help="Répertoire des PCAP temporaires")
    ap.add_argument("--logfile", default=os.path.join(RACINE, "logs", "mcp-rachidar.log"),
                    help="Alertes JSONL (lues par le tableau de bord et le SIEM)")
    ap.add_argument("-p", "--politique", default=None,
                    help="Politique déclarative (YAML) : serveurs et outils autorisés")
    ap.add_argument("--sans-sudo", action="store_true",
                    help="tcpdump a déjà le droit de capturer (setcap)")
    ap.add_argument("--pkexec", action="store_true",
                    help="demander les droits par une fenêtre du système au lieu de sudo")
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
    ap.add_argument("--precedent", default=None, help=argparse.SUPPRESS)   # usage interne
    args = ap.parse_args()

    if args.rotate_handler:
        sys.exit(executer_handler(args))
    sys.exit(executer_lancement(args))


if __name__ == "__main__":
    main()
