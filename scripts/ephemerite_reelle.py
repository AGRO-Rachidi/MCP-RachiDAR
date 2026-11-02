#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Validation REELLE de l'experience d'ephemerite (mission 7-bis, 7B.1 c).

Rejoue, avec de vrais conteneurs, le plan produit par
`banc_ephemerite.py --plan` : des serveurs MCP (image de la cible dnsrebind)
naissent et meurent aux instants prevus ; un client legitime leur envoie des
requetes aux instants prevus ; un scanner actif passe a intervalles reguliers ;
Zeek AVEC notre paquet ecoute en continu le pont du reseau du labo. On journalise
les instants REELS, pour comparer ensuite l'observe a la prediction du modele
(scripts/ephemerite_analyse.py).

Garde-fous (machine instable) : memoire disponible verifiee avant et pendant
(arret propre sous 1 Go), au plus 2 serveurs vivants a la fois (garanti par le
plan), conteneurs jetables, nettoyage dans tous les cas. Tout reste sur
mcp-sentinel-net ; aucun hote externe.

Le scanner (172.20.30.250) et le client legitime (172.20.30.251) ont des IP
fixes DISTINCTES : le trafic du scanner passe aussi devant Zeek, et l'analyse
doit l'exclure, sinon le passif "verrait" des serveurs grace au scanner.

Usage : python scripts/ephemerite_reelle.py <plan.json> <dossier_sortie>
"""
import json, os, subprocess, sys, threading, time
from datetime import datetime

RACINE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
IMAGE_SRV = "mcp-sentinel-lab-target-dnsrebind-vuln:latest"
PORT = 6300
IMAGE_PY = "python:3.12.11-slim"
IMAGE_ZEEK = "zeek/zeek:9.0.0"
IMAGE_ALPINE = "alpine:3.20.3"
RESEAU = "mcp-sentinel-net"
IP_SCANNER = "172.20.30.250"
IP_CLIENT = "172.20.30.251"
SEUIL_MO = 1024

verrou = threading.Lock()
t0 = None
journal = None


def sh(args):
    return subprocess.run(args, capture_output=True, text=True)


def memoire_dispo_mo():
    for l in open("/proc/meminfo"):
        if l.startswith("MemAvailable"):
            return int(l.split()[1]) // 1024
    return 0


def maintenant():
    return round(time.time() - t0, 3)


def noter(evt):
    """Ecrit un evenement horodate (secondes depuis t0) dans le journal.

    "t_debut" : instant ou l'action a ete LANCEE ; "t" : instant ou elle s'est
    terminee. Les deux comptent : docker run, par exemple, prend plusieurs
    secondes.
    """
    evt["t"] = maintenant()
    with verrou:
        journal.write(json.dumps(evt) + "\n")
        journal.flush()


naissances = {}  # id -> fil de naissance (la mort attend la naissance)


def naissance(s):
    debut = maintenant()
    r = sh(["docker", "run", "-d", "--rm", "--name", f"sentinel-{s['id']}",
            "--network", RESEAU, "--ip", s["ip"], IMAGE_SRV])
    noter({"type": "naissance", "id": s["id"], "ok": r.returncode == 0,
           "t_debut": debut, "memoire_mo": memoire_dispo_mo()})


def instant_ecoute(nom):
    """Instant (depuis t0) ou le serveur a ECRIT qu'il ecoute, lu dans son
    journal horodate par Docker. C'est le vrai debut de sa disponibilite,
    distinct de l'instant de lancement du conteneur."""
    r = sh(["docker", "logs", "-t", nom])
    for l in (r.stdout + r.stderr).splitlines():
        if "coute" in l:  # "a l'ecoute sur le port"
            horo = l.split()[0].rstrip("Z")
            base, _, frac = horo.partition(".")
            dt = datetime.strptime(base, "%Y-%m-%dT%H:%M:%S")
            epoch = (dt - datetime(1970, 1, 1)).total_seconds()
            return round(epoch + float("0." + (frac or "0")) - t0, 3)
    return None


def mort(s):
    f = naissances.get(s["id"])
    if f:
        f.join()
    debut = maintenant()
    ecoute = instant_ecoute(f"sentinel-{s['id']}")
    r = sh(["docker", "kill", f"sentinel-{s['id']}"])
    noter({"type": "mort", "id": s["id"], "ok": r.returncode == 0,
           "t_debut": debut, "t_ecoute": ecoute})


def requete(s):
    # Envoi d'un tools/list non authentifie par le client LEGITIME.
    debut = maintenant()
    r = sh(["docker", "exec", "m7b1-client", "python", "-I",
            "evasion_envoyer.py", s["ip"], str(PORT), "baseline"])
    reponse = (r.stderr.strip().split("reponse :")[-1].strip()
               if "reponse :" in r.stderr else r.stderr.strip()[-80:])
    noter({"type": "requete", "id": s["id"], "reponse": reponse[-60:],
           "t_debut": debut})


def passage_scan(cibles):
    debut = maintenant()
    r = sh(["docker", "exec", "m7b1-scanner", "python", "-I",
            "scanner_actif_minimal.py"] + cibles)
    res = []
    for l in r.stdout.splitlines():
        try:
            res.append(json.loads(l))
        except json.JSONDecodeError:
            pass
    noter({"type": "scan", "resultats": res, "t_debut": debut})


def main():
    global t0, journal
    plan = json.load(open(sys.argv[1]))
    sortie = os.path.abspath(sys.argv[2])
    os.makedirs(os.path.join(sortie, "zeek"), exist_ok=True)

    if memoire_dispo_mo() < SEUIL_MO:
        print("[ARRET] memoire disponible < 1 Go", file=sys.stderr)
        sys.exit(2)

    reseau_id = sh(["docker", "network", "inspect", RESEAU, "-f",
                    "{{.Id}}"]).stdout.strip()
    pont = "br-" + reseau_id[:12]
    serveurs = plan["serveurs"]
    cibles = [f"{s['ip']}:{PORT}" for s in serveurs]  # l'actif connait tout

    # Chronologie complete, triee : (instant, ordre, action, argument).
    chrono = []
    for s in serveurs:
        chrono.append((s["naissance"], 0, naissance, s))
        chrono.append((s["mort"], 2, mort, s))
        for t in s["requetes"]:
            chrono.append((t, 1, requete, s))
    for t in plan["scans"]:
        chrono.append((t, 1, passage_scan, cibles))
    chrono.sort(key=lambda e: (e[0], e[1]))

    journal = open(os.path.join(sortie, "evenements.jsonl"), "w")
    fils = []
    try:
        # Zeek en ecoute continue sur le pont, avec notre paquet.
        sh(["docker", "run", "-d", "--rm", "--name", "m7b1-zeek", "--net=host",
            "--cap-add=NET_RAW", "--cap-add=NET_ADMIN",
            "-v", f"{RACINE}:/data:ro", "-v", f"{sortie}/zeek:/out", "-w", "/out",
            IMAGE_ZEEK, "zeek", "-C", "-i", pont,
            "/data/zeek-mcp-sentinel/scripts", "LogAscii::use_json=T"])
        for nom, ip in (("m7b1-client", IP_CLIENT), ("m7b1-scanner", IP_SCANNER)):
            sh(["docker", "run", "-d", "--rm", "--name", nom, "--network", RESEAU,
                "--ip", ip, "-v", f"{RACINE}/scripts:/s", "-w", "/s",
                "--entrypoint", "sleep", IMAGE_PY, str(int(plan["W"]) + 300)])
        time.sleep(8)  # laisser Zeek ouvrir l'interface

        t0 = time.time()
        noter({"type": "debut", "pont": pont, "t0_epoch": t0,
               "memoire_mo": memoire_dispo_mo()})
        for instant, _, action, arg in chrono:
            while time.time() - t0 < instant:
                if memoire_dispo_mo() < SEUIL_MO:
                    noter({"type": "arret_memoire",
                           "memoire_mo": memoire_dispo_mo()})
                    raise SystemExit("[ARRET] memoire < 1 Go pendant l'experience")
                time.sleep(0.05)
            # Rien ne bloque la chronologie : chaque action part dans son fil.
            # Seule contrainte d'ordre : la mort d'un serveur attend la fin de
            # sa naissance (voir mort()).
            f = threading.Thread(target=action, args=(arg,))
            if action is naissance:
                naissances[arg["id"]] = f
            f.start()
            fils.append(f)
        while time.time() - t0 < plan["W"] + 5:
            time.sleep(0.2)
        for f in fils:
            f.join(timeout=30)
        noter({"type": "fin", "memoire_mo": memoire_dispo_mo()})
    finally:
        # Nettoyage dans tous les cas : serveurs restants, Zeek (vide ses
        # tampons a l'arret), client, scanner.
        for s in serveurs:
            sh(["docker", "kill", f"sentinel-{s['id']}"])
        sh(["docker", "stop", "-t", "15", "m7b1-zeek"])
        sh(["docker", "stop", "-t", "2", "m7b1-client", "m7b1-scanner"])
        # Zeek ecrit en root : on rend les journaux a l'utilisateur, sans sudo.
        sh(["docker", "run", "--rm", "-v", f"{sortie}/zeek:/d", IMAGE_ALPINE,
            "chown", "-R", f"{os.getuid()}:{os.getgid()}", "/d"])
        journal.close()


if __name__ == "__main__":
    main()
