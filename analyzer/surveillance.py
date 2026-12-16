"""
MCP-RachiDAR : état de la surveillance en direct, partagé par la commande et la page.

Pourquoi un fichier d'état : la capture doit pouvoir survivre à un redémarrage de la page,
et personne ne doit croire l'outil arrêté alors qu'il écoute encore. La page, la commande
et l'icône lisent donc le MÊME état, et chacun peut arrêter ce qu'un autre a lancé.
"""

import glob
import json
import os
import signal
import time

RACINE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DOSSIER_CAPTURE = os.path.join(RACINE, "run", "capture")
RESEAUX = "/sys/class/net"


def cartes(dossier=RESEAUX):
    """Cartes réseau présentes : [{"nom", "titre"}], les plus utiles d'abord."""
    trouvees = []
    try:
        noms = sorted(os.listdir(dossier))
    except OSError:
        return []
    for n in noms:
        ici = os.path.join(dossier, n)
        if n == "lo":
            rang, titre = 2, "Cet ordinateur seulement (programmes qui se parlent entre eux)"
        elif n.startswith("veth"):
            continue                      # une par conteneur : leur pont suffit
        elif os.path.isdir(os.path.join(ici, "bridge")):
            rang, titre = 3, "Réseau interne de conteneurs ou de machines virtuelles"
        elif os.path.isdir(os.path.join(ici, "wireless")):
            rang, titre = 1, "Wi-Fi"
        elif os.path.exists(os.path.join(ici, "device")):
            rang, titre = 0, "Câble réseau"
        else:
            rang, titre = 4, "Carte virtuelle"
        branchee = True
        if rang < 2:
            try:
                with open(os.path.join(ici, "carrier"), encoding="ascii") as f:
                    branchee = f.read().strip() == "1"
            except OSError:               # carte éteinte : le noyau refuse la lecture
                branchee = False
        trouvees.append((not branchee, rang, n, titre + ("" if branchee else " (non branché)")))
    return [{"nom": n, "titre": t} for _b, _r, n, t in sorted(trouvees)]


def _fichier(logs):
    return os.path.join(str(logs), "surveillance.json")


def noter(logs, interface):
    """Écrit par la commande « surveiller », avec SON numéro de processus."""
    fd = os.open(_fichier(logs), os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        json.dump({"pid": os.getpid(), "interface": interface, "debut": time.time()}, f)


def oublier(logs):
    try:
        os.remove(_fichier(logs))
    except OSError:
        pass


def capture_commencee(debut, dossier=DOSSIER_CAPTURE):
    """tcpdump ouvre son premier fichier dès qu'il a obtenu les droits."""
    for f in glob.glob(os.path.join(dossier, "mcp-*.pcap")):
        try:
            if os.path.getmtime(f) >= debut - 1:
                return True
        except OSError:
            pass                          # effacé entre-temps par l'analyse
    return False


def _est_la_notre(pid):
    """Après un redémarrage, ce numéro peut être celui d'un autre programme."""
    try:
        with open(f"/proc/{int(pid)}/cmdline", "rb") as f:
            args = f.read().split(b"\0")
    except (OSError, ValueError, TypeError):
        return False
    return b"surveiller" in args and any(os.path.basename(a) == b"mcp-rachidar" for a in args)


def etat(logs, dossier=DOSSIER_CAPTURE):
    """{"active": bool, "capture": bool, "interface", "depuis", "pid"}."""
    try:
        with open(_fichier(logs), encoding="utf-8") as f:
            e = json.load(f)
        pid, debut, interface = int(e["pid"]), float(e["debut"]), str(e["interface"])[:40]
    except (OSError, ValueError, KeyError, TypeError):
        return {"active": False, "capture": False}
    if pid <= 1 or not _est_la_notre(pid):
        return {"active": False, "capture": False}
    return {"active": True, "capture": capture_commencee(debut, dossier), "interface": interface,
            "depuis": time.strftime("%Y-%m-%dT%H:%M:%S%z", time.localtime(debut)), "pid": pid}


def arreter(logs):
    """Demande l'arrêt, comme Ctrl-C. True si une surveillance tournait."""
    e = etat(logs)
    if not e["active"]:
        return False
    try:
        # tout le groupe : la commande, l'analyse et tcpdump reçoivent le même signal
        if os.getpgid(e["pid"]) == e["pid"]:
            os.killpg(e["pid"], signal.SIGINT)
        else:
            os.kill(e["pid"], signal.SIGINT)
    except ProcessLookupError:
        pass
    return True
