#!/usr/bin/env python3
"""
MCP-RachiDAR, M9.6 : serveurs MCP ÉCRITS PAR D'AUTRES, pris dans le registre.

Sélection (fixée AVANT tout essai, docs/SERVEURS_TIERS.md) : paquets npm ou PyPI
du registre officiel déclarant un transport streamable-http à URL locale, sans
variable d'environnement obligatoire, licence open source vérifiée, classés par
téléchargements du dernier mois, un serveur par auteur. On essaie dans l'ordre,
on NOTE chaque échec et sa cause, jusqu'à 10 serveurs qui fonctionnent.

Pour chaque serveur :
  1. installation dans un conteneur JETABLE (seule étape avec Internet) ;
  2. lancement sur un réseau Docker INTERNE (aucune sortie possible), sans
     capacités, sans élévation de privilèges, mémoire bornée : c'est du code
     tiers ;
  3. le VRAI client officiel (SDK Python mcp 2.3.0, mode auto), dans l'espace
     réseau du serveur (comme sur un poste), liste les outils, et RIEN d'autre
     (jamais d'appel d'outil) ; trafic capturé ;
  4. la sonde active essaie depuis le réseau interne ;
  5. sondes PCAP et Zeek sur la capture : code de détection inchangé depuis le
     gel v0.9.4 pour ces deux sondes (score A).
Usage : python scripts/banc_serveurs_tiers.py mesures/m9.5/selection_m96.json mesures/m9.6
"""

import json
import os
import re
import subprocess
import sys
import time

RACINE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
RESEAU = "m96-interne"
SOUS_RESEAU = "172.31.96.0/24"
IP_SERVEUR, IP_SONDE = "172.31.96.10", "172.31.96.252"
IMG_NODE = "sentinel-ts-2026:2.4.0"          # Node.js 22.20.0, déjà local
IMG_PY = "python:3.12.11-slim"
IMG_CAPTURE = "mcp-sentinel-capture:4.99.4"
SRV, CAP = "m96-serveur", "m96-capture"
VISE = 10
# Code de la sonde active monté dans le conteneur : par défaut celui du dépôt ;
# BANC_ANALYSEUR permet de mesurer un score A avec la version committée
# (git archive HEAD analyzer), sans mélanger deux versions du code.
ANALYSEUR = os.path.abspath(os.environ.get("BANC_ANALYSEUR", os.path.join(RACINE, "analyzer")))
# Variables d'environnement GÉNÉRIQUES, sans secret, couramment lues par les
# serveurs pour choisir le transport HTTP et le port (ignorées sinon).
ENV_GENERIQUES = {"MCP_TRANSPORT_TYPE": "http", "MCP_TRANSPORT": "streamable-http",
                  "TRANSPORT": "streamable-http", "HOME": "/tmp", "NO_COLOR": "1"}


def sh(args, timeout=120, **kw):
    try:
        return subprocess.run(args, capture_output=True, text=True, timeout=timeout, **kw)
    except subprocess.TimeoutExpired:
        return subprocess.CompletedProcess(args, 124, "", "délai dépassé")


def memoire_mo():
    for l in open("/proc/meminfo"):
        if l.startswith("MemAvailable"):
            return int(l.split()[1]) // 1024
    return 0


def port_et_chemin(c):
    url = (c.get("transport") or {}).get("url", "")
    m = re.match(r"https?://[^/:]+:?([^/]*)(/.*)?$", url)
    port = m.group(1) if m else ""
    for a in c.get("packageArguments") or []:      # {--port} -> valeur ou défaut
        if a.get("name") and a["name"].strip("-") in port.strip("{}-"):
            port = str(a.get("value") or a.get("default") or "")
    if not port.isdigit():
        port = "8080"
    return int(port), (m.group(2) if m and m.group(2) else "/mcp")


def arguments(c, port):
    out = []
    for a in c.get("packageArguments") or []:
        val = a.get("value") or a.get("default")
        # Nom EXACT (tirets retirés) : « port » est aussi une sous-chaîne de
        # « --transport », défaut du premier passage (s14 avait reçu
        # « --transport 3000 »).
        if a.get("name") and a["name"].lower().lstrip("-") in ("port", "p", "http-port"):
            val = str(port)
        if a.get("type") == "positional" and val:
            out.append(str(val))
        elif a.get("type") == "named" and a.get("name"):
            if val is None and not a.get("isRequired"):
                if a.get("format") in (None, "boolean"):
                    out.append(a["name"])       # drapeau sans valeur (ex. --http)
                continue
            out += [a["name"], str(val)] if val is not None else [a["name"]]
    return out


def installer(c, dossier):
    os.makedirs(dossier, exist_ok=True)
    if c["registre"] == "npm":
        version = c["version"] if c["version"] != "latest" else "latest"
        r = sh(["docker", "run", "--rm", "--memory", "1g", "-e", "HOME=/tmp",
                "--user", f"{os.getuid()}:{os.getgid()}", "-v", f"{dossier}:/i",
                "--entrypoint", "npm", IMG_NODE, "install", "--no-audit", "--no-fund",
                "--ignore-scripts", "--prefix", "/i", f"{c['paquet']}@{version}"], timeout=900)
    else:
        r = sh(["docker", "run", "--rm", "--memory", "1g", "-e", "HOME=/tmp",
                "--user", f"{os.getuid()}:{os.getgid()}", "-v", f"{dossier}:/i", IMG_PY,
                "pip", "install", "--no-cache-dir", "--quiet", "--target", "/i",
                f"{c['paquet']}=={c['version']}"], timeout=900)
    return r.returncode == 0, (r.stderr or r.stdout)[-400:]


def commande(c, dossier, port):
    if c["registre"] == "npm":
        pj = json.load(open(os.path.join(dossier, "node_modules", c["paquet"], "package.json")))
        b = pj.get("bin")
        if isinstance(b, dict):
            b = next(iter(b.values()), None)
        if not b:
            return None
        return ["node", f"/i/node_modules/{c['paquet']}/{b}"] + arguments(c, port), IMG_NODE
    # PyPI : premier script console déclaré par le paquet.
    for d in os.listdir(dossier):
        ep = os.path.join(dossier, d, "entry_points.txt")
        if d.lower().startswith(c["paquet"].lower().replace("-", "_")) and os.path.exists(ep):
            txt = open(ep).read()
            m = re.search(r"\[console_scripts\]\s*\n([^=\s]+)\s*=\s*([^\s:]+):(\S+)", txt)
            if m:
                mod, fn = m.group(2), m.group(3)
                return (["python", "-c", f"import sys; sys.argv[0]='{m.group(1)}'; "
                         f"from {mod} import {fn}; sys.exit({fn}())"] + arguments(c, port),
                        IMG_PY)
    return None


def attendre_port(port, delai=45):
    fin = time.time() + delai
    while time.time() < fin:
        r = sh(["docker", "run", "--rm", "--network", f"container:{SRV}", IMG_PY, "python", "-c",
                f"import socket;socket.create_connection(('127.0.0.1',{port}),timeout=2)"], timeout=20)
        if r.returncode == 0:
            return True
        if not sh(["docker", "ps", "-q", "-f", f"name=^{SRV}$"]).stdout.strip():
            return False                         # le serveur est mort (journal lu ensuite)
        time.sleep(3)
    return False


CLIENT = r'''
import asyncio, json, sys
from mcp import Client
async def main(url):
    async with Client(url, mode="auto") as c:
        t = await c.list_tools()
        return {"version": c.protocol_version, "outils": [x.name for x in t.tools][:50],
                "nb_outils": len(t.tools)}
try:
    print(json.dumps({"ok": True, **asyncio.run(main(sys.argv[1]))}))
except Exception as e:
    print(json.dumps({"ok": False, "erreur": f"{type(e).__name__}: {e}"[:300]}))
'''


def essayer(c, sortie, politique):
    d = os.path.join(sortie, c["id"])
    os.makedirs(os.path.join(d, "pcap"), exist_ok=True)
    os.chmod(os.path.join(d, "pcap"), 0o777)
    res = {"id": c["id"], "nom": c["nom"], "paquet": c["paquet"], "version": c["version"],
           "registre": c["registre"], "licence": c.get("licence"), "depot": c["depot"],
           "telechargements_mois": c.get("telechargements_mois")}
    # Licences approuvées par l'OSI (identifiants SPDX lus dans l'API GitHub).
    if c.get("licence") not in ("MIT", "Apache-2.0", "BSD-3-Clause", "BSD-2-Clause", "ISC",
                                "MPL-2.0", "AGPL-3.0", "GPL-3.0", "GPL-2.0", "LGPL-3.0"):
        return {**res, "etape": "sélection", "echec": f"licence non vérifiée ({c.get('licence')})"}
    inst = os.path.join(sortie, "installations", c["id"])
    ok, msg = installer(c, inst)
    if not ok:
        return {**res, "etape": "installation", "echec": msg.strip().splitlines()[-1][:200]}
    port, chemin = port_et_chemin(c)
    cmd = commande(c, inst, port)
    if not cmd:
        return {**res, "etape": "lancement", "echec": "aucun exécutable déclaré par le paquet"}
    argv, image = cmd
    env = {**ENV_GENERIQUES, "PORT": str(port), "MCP_HTTP_PORT": str(port)}
    res.update(port=port, chemin=chemin, commande=" ".join(argv)[:300])
    sh(["docker", "rm", "-f", SRV, CAP])
    # Pas de --rm : si le serveur s'arrête au démarrage, son journal doit rester
    # lisible pour publier la CAUSE de l'échec (défaut du premier lancement).
    lancer = ["docker", "run", "-d", "--name", SRV, "--network", RESEAU, "--ip", IP_SERVEUR,
              "--memory", "512m", "--cap-drop", "ALL", "--security-opt", "no-new-privileges",
              "--user", f"{os.getuid()}:{os.getgid()}", "-v", f"{inst}:/i:ro", "-w", "/tmp",
              "-e", "PYTHONPATH=/i", "--entrypoint", argv[0]]
    for k, v in env.items():
        lancer += ["-e", f"{k}={v}"]
    r = sh(lancer + [image] + argv[1:])
    if r.returncode != 0:
        return {**res, "etape": "lancement", "echec": r.stderr.strip()[-200:]}
    if not attendre_port(port):
        lj = sh(["docker", "logs", "--tail", "15", SRV])
        journal = (lj.stderr + lj.stdout).replace("\n", " ")
        sh(["docker", "rm", "-f", SRV])
        return {**res, "etape": "écoute", "echec": f"port {port} jamais ouvert : {journal.strip()[-250:]}"}
    ecoute = sh(["docker", "exec", SRV, "sh", "-c", "cat /proc/net/tcp /proc/net/tcp6 2>/dev/null"]).stdout
    res["ecoute_toutes_interfaces"] = f":{port:04X} " in ecoute and (
        f"00000000:{port:04X}" in ecoute or f"00000000000000000000000000000000:{port:04X}" in ecoute)
    sh(["docker", "run", "-d", "--rm", "--init", "--name", CAP, "--network", f"container:{SRV}",
        "-v", f"{d}/pcap:/p", "--entrypoint", "tcpdump", IMG_CAPTURE, "-i", "any", "-U", "-s", "0",
        "-w", "/p/trafic.pcap", f"tcp port {port}"])
    time.sleep(3)
    r = sh(["docker", "run", "--rm", "--network", f"container:{SRV}", "-v",
            f"{RACINE}/mesures/py-site:/site:ro", "-e", "PYTHONPATH=/site", IMG_PY,
            "python", "-c", CLIENT, f"http://127.0.0.1:{port}{chemin}"], timeout=120)
    try:
        res["client"] = json.loads(r.stdout.strip().splitlines()[-1])
    except (ValueError, IndexError):
        res["client"] = {"ok": False, "erreur": (r.stderr or "aucune sortie")[-200:]}
    # Sonde active depuis le réseau interne (autre conteneur, autre adresse).
    r = sh(["docker", "run", "--rm", "--network", RESEAU, "--ip", IP_SONDE, "-v",
            f"{ANALYSEUR}:/a:ro", "-v", f"{RACINE}/mesures/py-site:/site:ro", "-v", f"{d}:/s",
            "-v", f"{politique}:/p.yml:ro", "-e", "PYTHONPATH=/site", "-w", "/a", IMG_PY,
            "python", "sonde_active.py", "-p", "/p.yml", "--cible", f"{IP_SERVEUR}:{port}",
            "-o", "/s/actif.jsonl", "-j", "/s/journal_actif.jsonl"], timeout=120)
    time.sleep(2)
    sh(["docker", "stop", "-t", "2", CAP])
    sh(["docker", "rm", "-f", SRV])
    return {**res, "etape": "terminé", "echec": None}


def main():
    selection, sortie = json.load(open(sys.argv[1])), os.path.abspath(sys.argv[2])
    # Option : ne rejouer que certains essais (« s20,s21 »), par exemple pour un
    # score B dans un dossier séparé, sans toucher au score A.
    seuls = set(sys.argv[3].split(",")) if len(sys.argv) > 3 else None
    os.makedirs(sortie, exist_ok=True)
    if not sh(["docker", "network", "inspect", RESEAU]).returncode == 0:
        sh(["docker", "network", "create", "--internal", "--subnet", SOUS_RESEAU, RESEAU])
    # Politique de la sonde active pour ce banc : plage interne, chemins déclarés.
    # « /mcp » (convention des SDK officiels) en TÊTE : l'ordre compte, la sonde
    # essaie les chemins dans l'ordre et le plafond par cible est de 6 requêtes.
    chemins = ["/mcp"] + sorted({port_et_chemin(c)[1] for c in selection} - {"/mcp"})
    politique = os.path.join(sortie, "politique_banc.yml")
    with open(politique, "w") as f:
        f.write("sonde_active:\n  actif: true\n  plages_autorisees: ['%s']\n"
                "  intervalle_min_secondes: 1.0\n  requetes_max_par_cible: 6\n"
                "  delai_secondes: 3.0\n  chemins: %s\n" % (SOUS_RESEAU, json.dumps(chemins)))
    journal = os.path.join(sortie, "essais.jsonl")
    # REPRISE : un essai déjà consigné n'est pas refait (séance interrompue) ;
    # un essai interrompu en cours, non consigné, est refait en entier.
    faits = {}
    if os.path.exists(journal):
        for l in open(journal):
            e = json.loads(l)
            faits[e["id"]] = e
    # RÉUSSITE = le serveur a ÉCOUTÉ et le client officiel a pu lui parler
    # (étape « terminé »), même si le serveur l'a refusé (401) : un serveur
    # protégé qui refuse proprement FONCTIONNE (définition révisée après s03).
    reussis = sum(1 for e in faits.values() if e.get("etape") == "terminé")
    for i, c in enumerate(selection):
        if reussis >= VISE:
            break
        if memoire_mo() < 1024:
            print("[ARRET] mémoire < 1 Go", file=sys.stderr)
            break
        c["id"] = f"s{i + 1:02d}"
        if seuls is not None and c["id"] not in seuls:
            continue
        if c["id"] in faits:
            continue
        print(f"[{c['id']}] {c['paquet']} {c['version']} ({c['registre']}) ...", flush=True)
        r = essayer(c, sortie, politique)
        if r.get("etape") == "terminé":
            reussis += 1
        print(f"      -> {r.get('etape')} : {r.get('echec') or r.get('client')}", flush=True)
        with open(journal, "a") as f:
            f.write(json.dumps(r, ensure_ascii=False) + "\n")
    print(f"[FIN] {reussis} serveur(s) pilotés avec succès ; journal {journal}")


if __name__ == "__main__":
    main()
