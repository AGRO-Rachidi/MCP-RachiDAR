#!/usr/bin/env python3
"""
MCP-RachiDAR, 9B.1 : extrait RÉDUIT, daté et versionné de la base OSV, limité
aux paquets des serveurs MCP publiés dans le registre officiel.

Entrées (non versionnées) :
  - donnees_tierces/osv/{npm,PyPI}-all.zip : exports OSV téléchargés par
    scripts/telecharger_osv.sh (empreintes et dates dans instantanes.jsonl) ;
  - mesures/registre/brut-2026-11-09/page-*.json : pages brutes du registre MCP
    officiel (M9.2, CC0), qui donnent les PAQUETS de chaque serveur.
Sortie (versionnée) : datasets/osv-mcp/extrait.json.gz, gzip reproductible :
  - « correspondance » : nom de serveur du registre -> paquets (npm, PyPI) ;
  - « fiches » : pour chaque fiche OSV qui touche un de ces paquets, identifiant,
    alias (CVE), résumé, dates, sévérité déclarée, plages et versions affectées
    DE CE PAQUET, source et licence (lue dans la fiche, pas devinée) ;
  - « provenance » : URL, dates de publication et de téléchargement, SHA-256 des
    archives, licences des sources (vérifiées le 2026-11-12,
    https://google.github.io/osv.dev/data/).
Usage : python scripts/construire_extrait_osv.py
"""

import glob
import gzip
import io
import json
import os
import zipfile
from collections import Counter

RACINE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
OSV = os.path.join(RACINE, "donnees_tierces", "osv")
BRUT = os.path.join(RACINE, "mesures", "registre", "brut-2026-11-09")
SORTIE = os.path.join(RACINE, "datasets", "osv-mcp", "extrait.json.gz")
ECOS = {"npm": "npm", "pypi": "PyPI"}           # registryType du registre -> écosystème OSV

# Licences des sources, vérifiées le 2026-11-12 sur https://google.github.io/osv.dev/data/
# (liste « Current data sources »). La source d'une fiche est lue dans la fiche.
LICENCES = {"GitHub Advisory Database": "CC-BY 4.0", "PyPI Advisory Database": "CC-BY 4.0",
            "OpenSSF Malicious Packages": "Apache 2.0", "Global Security Database": "CC0 1.0",
            "Python Software Foundation Database": "CC-BY 4.0"}


def source_de(fiche):
    """Source d'une fiche, d'après ses PROPRES champs (identifiant et liens)."""
    i = fiche.get("id", "")
    liens = " ".join(r.get("url", "") for r in fiche.get("references") or [])
    ds = json.dumps([a.get("database_specific") for a in fiche.get("affected") or []])
    if i.startswith("GHSA-"):
        return "GitHub Advisory Database"
    if i.startswith("PYSEC-"):
        return "PyPI Advisory Database"
    if i.startswith("MAL-") and "ossf/malicious-packages" in ds + liens:
        return "OpenSSF Malicious Packages"
    if i.startswith("GSD-"):
        return "Global Security Database"
    if i.startswith("PSF-"):
        return "Python Software Foundation Database"
    return "NON VÉRIFIÉE"


def paquets_du_registre():
    corresp, cibles = {}, set()
    for p in sorted(glob.glob(os.path.join(BRUT, "page-*.json"))):
        for s in json.load(open(p, encoding="utf-8")).get("servers", []):
            x = s.get("server", s)
            paq = [(ECOS[q["registryType"].lower()], q["identifier"]) for q in x.get("packages") or []
                   if str(q.get("registryType", "")).lower() in ECOS and q.get("identifier")]
            if paq:
                corresp.setdefault(x["name"], sorted(set(corresp.get(x["name"], []) + paq)))
                cibles.update(paq)
    return corresp, cibles


def main():
    corresp, cibles = paquets_du_registre()
    noms = {(e, n.lower()) for e, n in cibles}
    fiches, sources, provenance = [], Counter(), []
    for ligne in open(os.path.join(OSV, "instantanes.jsonl"), encoding="utf-8"):
        p = json.loads(ligne)
        if p["ecosysteme"] not in [x["ecosysteme"] for x in provenance]:
            provenance.append(p)
    for eco in ("npm", "PyPI"):
        with zipfile.ZipFile(os.path.join(OSV, f"{eco}-all.zip")) as z:
            for nom in sorted(z.namelist()):
                f = json.loads(z.read(nom))
                touches = [a for a in f.get("affected") or []
                           if (a.get("package") or {}).get("ecosystem") == eco
                           and (eco, str((a.get("package") or {}).get("name", "")).lower()) in noms]
                if not touches:
                    continue
                src = source_de(f)
                sources[src] += 1
                sev = (f.get("database_specific") or {}).get("severity")
                fiches.append({
                    "id": f["id"], "alias": sorted(f.get("aliases") or []),
                    "resume": (f.get("summary") or "")[:300], "publie": f.get("published"),
                    "modifie": f.get("modified"), "retire": f.get("withdrawn"),
                    "severite_declaree": sev, "source": src, "licence": LICENCES.get(src, "NON VÉRIFIÉE"),
                    "affecte": [{"ecosysteme": eco, "paquet": a["package"]["name"],
                                 "plages": a.get("ranges") or [], "versions": a.get("versions") or []}
                                for a in touches],
                })
    sortie = {
        "description": "Extrait OSV limité aux paquets des serveurs MCP du registre officiel (9B.1)",
        "provenance": provenance, "licences_sources": LICENCES,
        "licences_verifiees_le": "2026-11-12 (https://google.github.io/osv.dev/data/)",
        "registre": "pages brutes du 2026-11-09 (registry.modelcontextprotocol.io, CC0)",
        "nb_paquets_registre": len(cibles), "correspondance": corresp,
        "fiches": sorted(fiches, key=lambda x: x["id"]),
    }
    os.makedirs(os.path.dirname(SORTIE), exist_ok=True)
    tampon = io.BytesIO()
    # gzip reproductible : date nulle et nom vide dans l'en-tête.
    with gzip.GzipFile(filename="", mode="wb", fileobj=tampon, mtime=0) as g:
        g.write(json.dumps(sortie, ensure_ascii=False, sort_keys=True, indent=0).encode())
    open(SORTIE, "wb").write(tampon.getvalue())
    print(f"{len(cibles)} paquets MCP du registre ; {len(fiches)} fiches OSV retenues ; sources {dict(sources)}")
    print(f"-> {SORTIE} ({os.path.getsize(SORTIE)} octets)")


if __name__ == "__main__":
    main()
