#!/usr/bin/env python3
"""
Instantané du registre MCP officiel (M9.2), une seule fois, poliment.

Source : https://registry.modelcontextprotocol.io, GET /v0.1/servers
(paramètres limit, cursor, version=latest ; pagination par metadata.nextCursor),
d'après la documentation du dépôt modelcontextprotocol/registry (consultée le
2026-11-09). Données sous CC0 1.0 (conditions d'utilisation du registre,
article 10, en vigueur le 2025-09-02). Mention : « This data comes from the
Official MCP Registry ».

Ce script ne contacte QUE l'API du registre, jamais un serveur listé.

Sorties :
  - pages brutes : mesures/registre/brut-AAAA-MM-JJ/ (non versionnées) ;
  - instantané RÉDUIT : datasets/registre-mcp/instantane-AAAA-MM-JJ.json, avec
    seulement nom, version, statut et points d'accès distants (minimisation :
    les métadonnées contiennent des données personnelles, noms d'utilisateur
    GitHub, descriptions ; on ne garde que ce que la détection utilise) ;
  - empreinte SHA-256 dans datasets/registre-mcp/SHA256SUMS.
"""

import gzip
import hashlib
import json
import os
import sys
import time
import urllib.parse
import urllib.request
from datetime import datetime, timezone

BASE = "https://registry.modelcontextprotocol.io/v0.1/servers"
UA = "mcp-sentinel-registre/1.0 (recherche)"   # générique : aucune donnée personnelle
RACINE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def page(curseur):
    params = {"limit": "100", "version": "latest"}
    if curseur:
        params["cursor"] = curseur
    url = BASE + "?" + urllib.parse.urlencode(params)
    for essai in range(3):
        try:
            req = urllib.request.Request(url, headers={"User-Agent": UA,
                                                       "Accept": "application/json"})
            with urllib.request.urlopen(req, timeout=30) as r:
                return url, r.read()
        except Exception as exc:          # réseau lent : deux nouvelles tentatives
            print(f"  essai {essai + 1} échoué ({type(exc).__name__}), on réessaie",
                  file=sys.stderr)
            time.sleep(5)
    raise SystemExit(f"[ARRET] page inaccessible : {url}")


def reduire(donnees, serveurs):
    """Ajoute à serveurs la forme RÉDUITE des entrées d'une page."""
    for e in donnees.get("servers") or []:
        s = e.get("server") or {}
        meta = (e.get("_meta") or {}).get("io.modelcontextprotocol.registry/official") or {}
        serveurs.append({
            "name": s.get("name"), "version": s.get("version"),
            "status": meta.get("status"),
            "remotes": [{"type": r.get("type"), "url": r.get("url")}
                        for r in s.get("remotes") or [] if r.get("url")],
            "packages": len(s.get("packages") or []),
        })


def main():
    jour = datetime.now(timezone.utc).strftime("%Y-%m-%d")
    brut = os.path.join(RACINE, "mesures", "registre", f"brut-{jour}")
    os.makedirs(brut, exist_ok=True)
    serveurs, curseur, n = [], None, 0
    # REPRISE : un téléchargement interrompu (réseau lent, délai dépassé) repart
    # du curseur de la dernière page déjà écrite, sans redemander les autres.
    deja = sorted(f for f in os.listdir(brut) if f.startswith("page-"))
    for nom in deja:
        with open(os.path.join(brut, nom), "rb") as f:
            donnees = json.loads(f.read())
        reduire(donnees, serveurs)
        curseur = (donnees.get("metadata") or {}).get("nextCursor")
        n += 1
    debut = datetime.fromtimestamp(os.path.getmtime(os.path.join(brut, deja[0])),
                                   timezone.utc).isoformat(timespec="seconds") if deja \
        else datetime.now(timezone.utc).isoformat(timespec="seconds")
    if deja:
        print(f"  reprise après {n} pages ({len(serveurs)} serveurs)", file=sys.stderr)
    while curseur or n == 0:
        url, contenu = page(curseur)
        n += 1
        with open(os.path.join(brut, f"page-{n:04d}.json"), "wb") as f:
            f.write(contenu)
        donnees = json.loads(contenu)
        reduire(donnees, serveurs)
        curseur = (donnees.get("metadata") or {}).get("nextCursor")
        print(f"  page {n} : {len(serveurs)} serveurs cumulés", file=sys.stderr)
        if curseur:
            time.sleep(1.0)                # politesse : une page par seconde

    instantane = {
        "source": "Official MCP Registry",
        "mention": "This data comes from the Official MCP Registry",
        "licence": "CC0 1.0 Universal (conditions d'utilisation du registre, article 10)",
        "api": BASE + "?limit=100&version=latest",
        "telecharge_le": debut,
        # La collecte page à page dure longtemps : le registre a pu changer
        # entre la première et la dernière page (instantané non atomique).
        "collecte_terminee_le": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "pages": n,
        "nb_serveurs": len(serveurs),
        "nb_avec_point_distant": sum(1 for s in serveurs if s["remotes"]),
        "serveurs": serveurs,
    }
    dossier = os.path.join(RACINE, "datasets", "registre-mcp")
    os.makedirs(dossier, exist_ok=True)
    # gzip REPRODUCTIBLE (mtime=0) : même contenu, même empreinte.
    nom = f"instantane-{jour}.json.gz"
    chemin = os.path.join(dossier, nom)
    octets = gzip.compress(json.dumps(instantane, ensure_ascii=False, indent=1,
                                      sort_keys=True).encode(), mtime=0)
    with open(chemin, "wb") as f:
        f.write(octets)
    with open(os.path.join(dossier, "SHA256SUMS"), "a", encoding="utf-8") as f:
        f.write(f"{hashlib.sha256(octets).hexdigest()}  {nom}\n")
    print(f"[FIN] {chemin} : {instantane['nb_serveurs']} serveurs, "
          f"{instantane['nb_avec_point_distant']} avec point d'accès distant, {n} pages")


if __name__ == "__main__":
    main()
