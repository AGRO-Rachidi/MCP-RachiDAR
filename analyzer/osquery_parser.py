#!/usr/bin/env python3
"""
MCP-SENTINEL : inventaire des POSTES par osquery (M9.3).

POURQUOI. Beaucoup d'usages MCP sont LOCAUX : le client (Claude Desktop,
Cursor, VS Code, Claude Code) lance lui-même le serveur et lui parle par stdio,
sans aucun paquet réseau. Aucune sonde réseau ne peut les voir
(docs/OBJECTIONS_RESTANTES.md, objection 3). Un agent sur le poste, lui, voit
les fichiers de configuration, les processus et les ports en écoute.
osquery est un agent libre très répandu dans les SOC ; le pack
osquery/mcp_sentinel_pack.conf lui pose ces questions, ce module lit les
réponses et les verse au même graphe Neo4j que les sondes réseau.

Entrées acceptées :
  - un dossier de sorties « osqueryi --json » nommées <requête>.json ;
  - un journal de résultats du démon osqueryd (une ligne JSON par résultat,
    clés name, hostIdentifier, snapshot ou columns).

Sorties (JSONL, couche graphe) :
  - CONFIG_MCP_POSTE : fichier de configuration MCP présent (chemin, client
    déduit, empreinte, date) ; le CONTENU n'est jamais lu (clés d'API possibles) ;
  - SERVEUR_POSTE_OBSERVE : processus serveur MCP, avec transport (http si un
    port est en écoute, sinon stdio probable), ligne de commande EXPURGÉE.

Limites écrites : nécessite osquery sur les postes GÉRÉS ; un appareil non
géré reste hors de portée ; la détection par ligne de commande est
heuristique ; seules les requêtes linux sont éprouvées (docs/INVENTAIRE_POSTE.md).
"""

import argparse
import glob
import hashlib
import json
import os
import re
import sys
from datetime import datetime, timezone

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from mcp_common import charger_json, ecrire_jsonl  # noqa: E402

# Client MCP déduit du chemin (sources : docs/INVENTAIRE_POSTE.md).
CLIENTS = [
    (re.compile(r"claude_desktop_config\.json$"), "claude-desktop", "utilisateur"),
    (re.compile(r"/\.cursor/mcp\.json$|\\\.cursor\\mcp\.json$"), "cursor", None),
    (re.compile(r"Code[/\\]User[/\\]mcp\.json$"), "vscode", "utilisateur"),
    (re.compile(r"[/\\]\.vscode[/\\]mcp\.json$"), "vscode", "projet"),
    (re.compile(r"[/\\]\.claude\.json$"), "claude-code", "utilisateur"),
    (re.compile(r"[/\\]\.copilot[/\\]mcp-config\.json$"), "copilot-cli", "utilisateur"),
    # .mcp.json à la racine d'un projet : format « portable » (Claude Code, et
    # VS Code s'il est activé) : on ne tranche pas.
    (re.compile(r"[/\\]\.mcp\.json$"), "claude-code-ou-portable", "projet"),
]

# Expurgation des lignes de commande (minimisation, posture DPO).
DRAPEAUX_SECRETS = re.compile(r"^--?(api[-_]?key|token|secret|password|passwd|pass|auth"
                              r"|access[-_]?token|bearer|key|credentials?)$", re.I)
CLE_SENSIBLE = re.compile(r"(key|token|secret|pass|auth|credential)", re.I)
JETON_PROBABLE = re.compile(r"^[A-Za-z0-9_\-]{24,}$")
MASQUE = "[MASQUÉ]"

# Processus ENVELOPPES : ils lancent le vrai serveur (su, bash -c, npx...).
# Regroupés avec lui, jamais retenus comme commande représentative.
ENVELOPPES = {"su", "sudo", "bash", "sh", "dash", "zsh", "env", "tail", "npx", "npm",
              "uvx", "uv", "cmd.exe", "powershell.exe"}

# Raisons de correspondance d'un processus (même liste que le pack).
INDICES = ["modelcontextprotocol", "mcp-server", "server-mcp", "mcp_server",
           "mcp.server", "fastmcp", "-mcp", "/mcp-"]


def expurger(cmdline):
    """Ligne de commande sans valeurs secrètes probables."""
    sortie, masquer_suivant = [], False
    # Identifiants dans une URL : scheme://utilisateur:motdepasse@hote (constat 14).
    cmdline = re.sub(r"(://)[^/@\s]+@", rf"\1{MASQUE}@", cmdline or "")
    for jeton in (cmdline or "").split():
        if masquer_suivant:
            sortie.append(MASQUE)
            masquer_suivant = False
            continue
        if "=" in jeton:
            cle, _, val = jeton.partition("=")
            if CLE_SENSIBLE.search(cle) and val:
                sortie.append(f"{cle}={MASQUE}")
                continue
        # « -p secret » (mots de passe de mysql, sshpass...), « Bearer secret ».
        if DRAPEAUX_SECRETS.match(jeton) or jeton == "-p" or jeton.lower().strip("'\"").endswith("bearer"):
            sortie.append(jeton)
            masquer_suivant = True
            continue
        # Une longue chaîne sans / ni . ressemble plus à un jeton qu'à un chemin.
        if JETON_PROBABLE.match(jeton) and not jeton.startswith("-"):
            sortie.append(MASQUE)
            continue
        sortie.append(jeton)
    return " ".join(sortie)[:500]


def paquet_serveur(cmdline):
    """Nom de paquet ou de script du serveur MCP, si on le reconnaît."""
    for jeton in (cmdline or "").split():
        if jeton.startswith("@") and "/" in jeton:
            # Paquet npm à portée : « @scope/nom » ou « @scope/nom@1.2.3 ».
            return "@" + jeton[1:].split("@")[0]
        # Paquet npm installé, lancé par son chemin : .../node_modules/<paquet>/...
        m = re.search(r"node_modules[/\\](@[^/\\]+[/\\][^/\\]+|[^/\\@][^/\\]*)",
                      jeton.replace("\\", "/"))
        if m and ("mcp" in m.group(1).lower() or "modelcontextprotocol" in m.group(1)):
            return m.group(1)
        if jeton.startswith("-") or "mcp" not in jeton.lower():
            continue
        # Élément de chemin qui porte « mcp » (/opt/meteo-mcp/server.py -> meteo-mcp).
        return next(p for p in reversed(jeton.replace("\\", "/").split("/"))
                    if "mcp" in p.lower())
    return None


def raisons(cmdline):
    c = (cmdline or "").lower()
    return [i for i in INDICES if i in c]


def client_et_portee(chemin):
    for motif, client, portee in CLIENTS:
        if motif.search(chemin):
            if portee is None:      # Cursor : global si directement sous le dossier personnel
                portee = "utilisateur" if re.search(r"^(/home/[^/]+|/root|/Users/[^/]+)/\.cursor/",
                                                    chemin) else "projet"
            return client, portee
    return "inconnu", None


# --- lecture des résultats osquery ----------------------------------------------

def lire_resultats(chemin):
    """{(poste, requête): [lignes]} depuis un dossier osqueryi ou un journal osqueryd."""
    res = {}
    if os.path.isdir(chemin):
        poste = os.path.basename(os.path.normpath(chemin))
        for f in sorted(glob.glob(os.path.join(chemin, "*.json"))):
            requete = os.path.splitext(os.path.basename(f))[0]
            with open(f, encoding="utf-8", errors="replace") as fh:
                contenu = fh.read().strip()
            lignes = charger_json(contenu) if contenu else []
            res[(poste, requete)] = lignes if isinstance(lignes, list) else []   # M10.4
        return res
    ignorees = 0
    with open(chemin, encoding="utf-8", errors="replace") as fh:
        for ligne in fh:
            if not ligne.strip():
                continue
            # M10.4 : ligne illisible ou qui n'est pas un objet : ignorée et comptée.
            d = charger_json(ligne)
            if not isinstance(d, dict) or not isinstance(d.get("name", ""), str):
                ignorees += 1
                continue
            # Nom d'une requête de pack : « pack_<pack>_<requête> ».
            requete = d.get("name", "").split("_", 2)[-1] if d.get("name", "").startswith(
                "pack_") else d.get("name", "")
            requete = next((q for q in ("mcp_configs", "mcp_processus", "mcp_ports_ecoute",
                                        "mcp_poste_adresses") if requete.startswith(q)), requete)
            lignes = d.get("snapshot") or ([d["columns"]] if d.get("columns") else [])
            if not isinstance(lignes, list):
                ignorees += 1
                continue
            res.setdefault((str(d.get("hostIdentifier", "?")), requete), []).extend(lignes)
    if ignorees:
        print(f"[AVERTISSEMENT] {chemin} : {ignorees} ligne(s) illisible(s) ignorée(s)",
              file=sys.stderr)
    return res


def _requete(res, poste, prefixe, requis=(), entiers=()):
    """Lignes d'une requête pour un poste.

    M10.4 : une ligne vient d'un poste peut-être compromis, ou d'une autre version
    d'osquery. On ne garde que les objets dont les colonnes REQUISES sont des
    textes (osquery rend toutes ses colonnes en texte) et dont les colonnes
    ENTIÈRES (pid, port) sont des nombres ; les autres sont écartées et comptées
    dans _ECARTEES (affiché par evenements()), jamais fatales."""
    out = []
    for (p, q), lignes in res.items():
        if p != poste or not q.startswith(prefixe):
            continue
        for l in lignes:
            if (isinstance(l, dict)
                    and all(isinstance(l.get(c), str) for c in requis)
                    and all(str(l.get(c, "")).isdigit() for c in entiers)):
                out.append(l)
            else:
                _ECARTEES[0] += 1
    return out


_ECARTEES = [0]


def _texte(valeur):
    """Colonne lue comme texte : None ou autre type -> "" (M10.4)."""
    return valeur if isinstance(valeur, str) else ""


def evenements(res, ts=None):
    ts = ts or datetime.now(timezone.utc).isoformat(timespec="seconds")
    evts = []
    _ECARTEES[0] = 0
    # M10 (audit, constat 12) : l'adresse est DÉCLARÉE par le poste. Deux postes qui
    # revendiquent la même : l'un se trompe ou ment (il se ferait passer pour l'autre dans
    # le graphe). On ne tranche pas : ni l'un ni l'autre ne l'obtient, et c'est dit.
    revendiquees = {}
    for p in {str(p) for p, _ in res}:
        for a in _requete(res, p, "mcp_poste_adresses", ("address",)):
            revendiquees.setdefault(a["address"], set()).add(p)
    _ECARTEES[0] = 0
    for poste in sorted({str(p) for p, _ in res}):
        adresses = [a["address"] for a in _requete(res, poste, "mcp_poste_adresses", ("address",))]
        contestees = [a for a in adresses if len(revendiquees[a]) > 1]
        sures = [a for a in adresses if a not in contestees]
        poste_ip = sures[0] if sures else None
        base = {"timestamp": ts, "source": "poste", "poste": poste, "poste_ip": poste_ip}
        if contestees:
            base["adresses_contestees"] = contestees
            print(f"[AVERTISSEMENT] osquery : {poste} revendique {', '.join(contestees)}, "
                  "aussi revendiquée par un autre poste : à vérifier", file=sys.stderr)
        for c in _requete(res, poste, "mcp_configs", ("path",)):
            client, portee = client_et_portee(c["path"])
            evts.append({**base, "evenement": "CONFIG_MCP_POSTE",
                         "utilisateur": c.get("username"), "chemin": c["path"],
                         "client": client, "portee": portee,
                         "sha256": c.get("sha256") or None,
                         "modifie_le": int(c["mtime"]) if str(c.get("mtime", "")).isdigit() else None})
        ecoutes = {}
        for e in _requete(res, poste, "mcp_ports_ecoute", ("address",), ("pid", "port")):
            ecoutes.setdefault(str(e["pid"]), []).append((e["address"], int(e["port"])))
        # Un serveur = plusieurs processus (enveloppe su/bash/npx puis
        # interpréteur) : on les REGROUPE par identité (paquet, sinon empreinte
        # de la commande). Constaté au premier passage réel : chaque serveur
        # apparaissait deux ou trois fois.
        groupes = {}
        for p in _requete(res, poste, "mcp_processus", (), ("pid",)):
            if str(p.get("name", "")).startswith("osquery"):
                continue              # osquery se trouve lui-même (motifs dans sa requête)
            paquet = paquet_serveur(_texte(p.get("cmdline")))
            cle = paquet or hashlib.sha256(expurger(_texte(p.get("cmdline"))).encode()).hexdigest()[:12]
            groupes.setdefault(cle, []).append(p)
        for cle, procs in groupes.items():
            vrais = [p for p in procs if _texte(p.get("name")) not in ENVELOPPES] or procs
            p = vrais[-1]
            pids = sorted(int(x["pid"]) for x in procs)
            ports = sorted({e for x in procs for e in ecoutes.get(str(x["pid"]), [])})
            commande = expurger(_texte(p.get("cmdline")))
            paquet = paquet_serveur(_texte(p.get("cmdline")))
            evt = {**base, "evenement": "SERVEUR_POSTE_OBSERVE",
                   "pid": int(p["pid"]), "pids": pids, "uid": p.get("uid"),
                   "processus": p.get("name"),
                   "commande": commande, "paquet": paquet, "raisons": raisons(_texte(p.get("cmdline"))),
                   "transport": "http" if ports else "stdio-probable",
                   "ecoute": [f"{a}:{port}" for a, port in ports]}
            if ports:
                adr, port = ports[0]
                # Écoute sur toutes les interfaces ou sur l'adresse du poste :
                # joignable du réseau, même clé (adresse, port) que les sondes réseau.
                evt["expose_reseau"] = adr in ("0.0.0.0", "::") or adr in adresses
                evt["serveur_ip"], evt["serveur_port"] = poste_ip, port
            else:
                evt["expose_reseau"] = False
                # Serveur stdio : pas de port. Identité stable dans le poste
                # (paquet ou empreinte de la commande expurgée), pas le pid.
                evt["serveur_ip"], evt["serveur_port"] = poste_ip, f"stdio:{cle}"
            evts.append(evt)
    if _ECARTEES[0]:
        print(f"[AVERTISSEMENT] osquery : {_ECARTEES[0]} ligne(s) incomplète(s) ou mal "
              "typée(s) écartée(s)", file=sys.stderr)
    return evts


def main():
    ap = argparse.ArgumentParser(description="Inventaire MCP des postes (résultats osquery)")
    ap.add_argument("resultats", help="dossier osqueryi (<requête>.json) ou journal osqueryd")
    ap.add_argument("-g", "--graphlog", help="événements JSONL pour Neo4j")
    args = ap.parse_args()
    evts = evenements(lire_resultats(args.resultats))
    for e in evts:
        ecrire_jsonl(e, args.graphlog)
        if e["evenement"] == "CONFIG_MCP_POSTE":
            print(f"CONFIG   {e['poste']} {str(e['utilisateur'] or '-'):10} {e['client']:24} {e['chemin']}")
        else:
            print(f"SERVEUR  {e['poste']} {e['transport']:15} expose_reseau={e['expose_reseau']!s:5} "
                  f"{','.join(e['ecoute']) or '-':16} {e['paquet'] or '?'} (pid {e['pids']}) : "
                  f"{e['commande'][:70]}")
    print(f"{len(evts)} événement(s)", file=sys.stderr)


if __name__ == "__main__":
    main()
