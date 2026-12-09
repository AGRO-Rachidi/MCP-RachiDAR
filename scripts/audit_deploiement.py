#!/usr/bin/env python3
"""
MCP-SENTINEL, M10.3 : audit du durcissement du DÉPLOIEMENT de l'outil.

Pourquoi un auditeur plutôt qu'un simple « j'ai durci » : la même grille, appliquée
avant (score A, arbre gelé) et après (score B), rend la mesure vérifiable par un
tiers. Elle lit les fichiers BRUTS (pas « docker compose config », qui remplace les
variables et cacherait un mot de passe de repli écrit en dur).

Périmètre : ce que l'outil DÉPLOIE chez un utilisateur, c'est-à-dire le service
neo4j (docker-compose.yml), Zeek en direct (scripts/demo_continue.sh) et les
fichiers de secrets. Les cibles vulnérables du labo et les bancs de mesure jetables
sont HORS périmètre (vulnérables exprès, ou jamais déployés).

Usage :
  python scripts/audit_deploiement.py [--racine DOSSIER] [--env FICHIER]
                                      [--execution] [--sortie resultats.json]
  --execution : vérifie aussi le conteneur sentinel-neo4j EN MARCHE (docker inspect),
  car un fichier peut être juste et le conteneur lancé avec une ancienne configuration.
"""

import argparse
import json
import os
import re
import stat
import subprocess
import sys

import yaml

VALEUR_EXEMPLE = "change-me-in-env-file"


def critere(nom, ok, detail):
    return {"critere": nom, "ok": bool(ok), "detail": detail}


def auditer_neo4j(racine):
    """Service neo4j du docker-compose.yml : huit critères."""
    texte = open(os.path.join(racine, "docker-compose.yml"), encoding="utf-8").read()
    svc = yaml.safe_load(texte)["services"]["neo4j"]
    user = str(svc.get("user", ""))
    caps_ret = [str(c).upper() for c in svc.get("cap_drop", [])]
    secu = [str(s) for s in svc.get("security_opt", [])]
    auth = str(svc.get("environment", {}).get("NEO4J_AUTH", ""))
    ports = [str(p) for p in svc.get("ports", [])]
    return [
        critere("neo4j : utilisateur non root",
                user and not re.match(r"^(0|root)(:|$)", user), f"user={user or 'absent (root)'}"),
        critere("neo4j : système de fichiers en lecture seule",
                svc.get("read_only") is True, f"read_only={svc.get('read_only')}"),
        critere("neo4j : toutes les capacités Linux retirées",
                "ALL" in caps_ret and not svc.get("cap_add"),
                f"cap_drop={caps_ret} cap_add={svc.get('cap_add')}"),
        critere("neo4j : pas d'élévation de privilèges",
                any(s.replace("=", ":") in ("no-new-privileges:true", "no-new-privileges") for s in secu),
                f"security_opt={secu}"),
        critere("neo4j : limite de mémoire", svc.get("mem_limit"), f"mem_limit={svc.get('mem_limit')}"),
        critere("neo4j : limite de processeur", svc.get("cpus"), f"cpus={svc.get('cpus')}"),
        critere("neo4j : limite du nombre de processus", svc.get("pids_limit"),
                f"pids_limit={svc.get('pids_limit')}"),
        # « ${VAR:-défaut} » démarre avec un mot de passe connu de tous si .env manque ;
        # « ${VAR:?message} » refuse de démarrer : c'est ce qu'on veut.
        critere("neo4j : mot de passe obligatoire, sans valeur de repli",
                "${NEO4J_PASSWORD:?" in auth and ":-" not in auth, f"NEO4J_AUTH={auth}"),
        critere("neo4j : ports liés à 127.0.0.1 seulement",
                ports and all(p.startswith("127.0.0.1:") for p in ports), f"ports={ports}"),
    ]


def commande_zeek(racine):
    """Recolle la commande « docker run ... demo-zeek » (lignes terminées par « \\ »)."""
    lignes = open(os.path.join(racine, "scripts", "demo_continue.sh"), encoding="utf-8").read()
    lignes = lignes.replace("\\\n", " ")
    for ligne in lignes.splitlines():
        if "docker run" in ligne and "demo-zeek" in ligne:
            return ligne
    return ""


def auditer_zeek(racine):
    cmd = commande_zeek(racine)
    ajoutees = sorted(set(c.upper() for c in re.findall(r"--cap-add[= ](\S+)", cmd)))
    montages = re.findall(r"-v\s+\"?([^\s\"]+)\"?", cmd)
    code = [m for m in montages if m.endswith(":/data") or m.endswith(":/data:ro")]
    user = re.search(r"--user[= ](\S+)", cmd)
    return [
        # Critère gardé même s'il échoue : essai M10.3, la capture est refusée à un compte
        # ordinaire (« pcap_error: socket: Operation not permitted »), car Docker n'accorde
        # pas les capacités ajoutées à un utilisateur non root. Exception documentée.
        critere("zeek : utilisateur non root",
                user and not re.match(r"^\"?(0|root)(:|$)", user.group(1)),
                f"user={user.group(1) if user else 'absent (root)'}"),
        critere("zeek : toutes les capacités retirées puis seulement NET_RAW et NET_ADMIN",
                re.search(r"--cap-drop[= ]ALL", cmd) and set(ajoutees) <= {"NET_RAW", "NET_ADMIN"},
                f"cap-drop ALL={'oui' if re.search(r'--cap-drop[= ]ALL', cmd) else 'non'} cap-add={ajoutees}"),
        critere("zeek : pas d'élévation de privilèges",
                "no-new-privileges" in cmd, "no-new-privileges présent" if "no-new-privileges" in cmd else "absent"),
        critere("zeek : système de fichiers en lecture seule", "--read-only" in cmd,
                "--read-only présent" if "--read-only" in cmd else "absent"),
        critere("zeek : limite de mémoire", re.search(r"--memory[= ]", cmd),
                "présente" if re.search(r"--memory[= ]", cmd) else "absente"),
        critere("zeek : limite du nombre de processus", "--pids-limit" in cmd,
                "présente" if "--pids-limit" in cmd else "absente"),
        critere("zeek : code du dépôt monté en lecture seule",
                code and all(m.endswith(":ro") for m in code), f"montages={montages}"),
    ]


def auditer_secrets(racine, chemin_env):
    """Fichiers de secrets : droits, mot de passe d'exemple, repli dans les scripts."""
    res = []
    if os.path.exists(chemin_env):
        mode = stat.S_IMODE(os.stat(chemin_env).st_mode)
        res.append(critere(".env lisible par son seul propriétaire", mode & 0o077 == 0, f"droits={oct(mode)}"))
        valeurs = dict(l.strip().split("=", 1) for l in open(chemin_env, encoding="utf-8")
                       if "=" in l and not l.lstrip().startswith("#"))
        # On ne LIT que l'égalité avec la valeur d'exemple : le secret n'est jamais affiché.
        res.append(critere(".env : mot de passe Neo4j différent de la valeur d'exemple",
                           valeurs.get("NEO4J_PASSWORD", VALEUR_EXEMPLE) != VALEUR_EXEMPLE,
                           "valeur d'exemple" if valeurs.get("NEO4J_PASSWORD", VALEUR_EXEMPLE) == VALEUR_EXEMPLE
                           else "personnalisé (non affiché)"))
        res.append(critere(".env : clé de session du tableau de bord fixée", valeurs.get("FLASK_SECRET_KEY"),
                           "présente (non affichée)" if valeurs.get("FLASK_SECRET_KEY") else "absente"))
    else:
        res.append(critere(".env présent", False, f"{chemin_env} absent"))
    comptes = os.path.join(racine, "secrets", "comptes.json")
    if os.path.exists(comptes):
        mode = stat.S_IMODE(os.stat(comptes).st_mode)
        res.append(critere("secrets/comptes.json lisible par son seul propriétaire", mode & 0o077 == 0,
                           f"droits={oct(mode)}"))
    # Un mot de passe de repli dans un script lancé par l'utilisateur vaut un mot de passe en dur.
    # Grille élargie au code Python (analyzer/, dashboard/) le 2026-11-14, AVANT la
    # mesure B ; le score A a été remesuré avec cette grille. L'auditeur lui-même est
    # exclu : il contient la valeur d'exemple pour la reconnaître.
    fautifs = []
    for dossier, ext in (("scripts", (".sh", ".py")), ("analyzer", (".py",)), ("dashboard", (".py",))):
        chemin = os.path.join(racine, dossier)
        if not os.path.isdir(chemin):
            continue
        for nom in sorted(os.listdir(chemin)):
            if nom.endswith(ext) and nom != "audit_deploiement.py" and VALEUR_EXEMPLE in open(
                    os.path.join(chemin, nom), encoding="utf-8", errors="replace").read():
                fautifs.append(f"{dossier}/{nom}")
    res.append(critere("code : aucun mot de passe de repli écrit en dur", not fautifs,
                       f"fautifs={fautifs}"))
    return res


def auditer_execution():
    """Conteneur sentinel-neo4j réellement lancé (s'il existe)."""
    try:
        sortie = subprocess.run(["docker", "inspect", "sentinel-neo4j"], capture_output=True,
                                text=True, timeout=20, check=True).stdout
    except (subprocess.SubprocessError, OSError):
        return [critere("exécution : conteneur sentinel-neo4j inspecté", False, "absent ou inaccessible")]
    c = json.loads(sortie)[0]
    h = c["HostConfig"]
    return [
        critere("exécution : utilisateur non root", c["Config"].get("User") not in ("", "0", "root"),
                f"User={c['Config'].get('User')!r}"),
        critere("exécution : lecture seule", h.get("ReadonlyRootfs"), f"ReadonlyRootfs={h.get('ReadonlyRootfs')}"),
        critere("exécution : capacités retirées", "ALL" in (h.get("CapDrop") or []), f"CapDrop={h.get('CapDrop')}"),
        critere("exécution : pas d'élévation", any("no-new-privileges" in s for s in h.get("SecurityOpt") or []),
                f"SecurityOpt={h.get('SecurityOpt')}"),
        critere("exécution : limites mémoire et processus", h.get("Memory") and h.get("PidsLimit"),
                f"Memory={h.get('Memory')} PidsLimit={h.get('PidsLimit')}"),
    ]


def main():
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    racine_defaut = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    p.add_argument("--racine", default=racine_defaut)
    p.add_argument("--env", default=None)
    p.add_argument("--execution", action="store_true")
    p.add_argument("--sortie")
    a = p.parse_args()
    resultats = (auditer_neo4j(a.racine) + auditer_zeek(a.racine)
                 + auditer_secrets(a.racine, a.env or os.path.join(a.racine, ".env")))
    if a.execution:
        resultats += auditer_execution()
    for r in resultats:
        print(f"[{'OK ' if r['ok'] else 'NON'}] {r['critere']} ({r['detail']})")
    n_ok = sum(r["ok"] for r in resultats)
    print(f"\nscore : {n_ok}/{len(resultats)} critères satisfaits")
    if a.sortie:
        with open(a.sortie, "w", encoding="utf-8") as f:
            json.dump({"satisfaits": n_ok, "total": len(resultats), "criteres": resultats},
                      f, ensure_ascii=False, indent=1)
    return 0


if __name__ == "__main__":
    sys.exit(main())
