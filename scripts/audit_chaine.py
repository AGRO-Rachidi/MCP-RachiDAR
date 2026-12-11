#!/usr/bin/env python3
"""
MCP-RachiDAR, M10.5 : audit de la CHAÎNE D'APPROVISIONNEMENT.

Pourquoi une grille : la même, appliquée avant (score A, arbre d'avant M10.5) et
après (score B), rend la mesure vérifiable par un tiers, comme en M10.3.

Elle répond à trois questions :
  1. Sait-on EXACTEMENT ce qu'on installe ? (versions figées, transitives comprises,
     inventaire SBOM)
  2. Peut-on nous glisser un paquet modifié ? (empreintes SHA-256 exigées à
     l'installation, actions GitHub et images Docker figées par empreinte)
  3. Installe-t-on une faille connue sans le savoir ? (audit des vulnérabilités en
     CI, et registre écrit de celles qu'on accepte, avec justification)

Le critère « vulnérabilités » lit un ou plusieurs rapports JSON de pip-audit (on ne
contacte aucun service ici : l'audit en ligne est fait par la CI ou à la main).

Usage :
  python scripts/audit_chaine.py [--racine DOSSIER] [--pip-audit rapport.json ...]
                                 [--sortie resultats.json]
"""

import argparse
import glob
import json
import os
import re
import sys

import yaml

# Paquets de DÉVELOPPEMENT : ils ne doivent pas être installés pour faire tourner
# l'outil (moins de code exécuté chez l'utilisateur = moins de surface d'attaque).
PAQUETS_DEV = {"pytest", "hypothesis", "sigma-cli", "pysigma", "pysigma-backend-opensearch"}
IMAGES_OUTIL = ("neo4j", "zeek/zeek")          # images que l'outil DÉPLOIE (M10.3)


def critere(nom, ok, detail):
    return {"critere": nom, "ok": bool(ok), "detail": detail}


def _lignes_paquets(chemin):
    """Lignes « nom==version » ou « nom>=... » d'un fichier requirements (sans -r, -c...)."""
    sortie = []
    for ligne in open(chemin, encoding="utf-8"):
        ligne = ligne.split("#", 1)[0].strip().rstrip("\\").strip()
        if ligne and not ligne.startswith("-"):
            sortie.append(ligne)
    return sortie


def _nom(spec):
    return re.split(r"[=<>!~\[; ]", spec, 1)[0].lower().replace("_", "-")


def auditer_declarations(racine):
    fichiers = sorted(glob.glob(os.path.join(racine, "requirements*.txt")))
    specs = [(os.path.basename(f), s) for f in fichiers for s in _lignes_paquets(f)]
    non_figees = [f"{f}:{s}" for f, s in specs if "==" not in s]
    outil = os.path.join(racine, "requirements.txt")
    dev_dans_outil = sorted({_nom(s) for s in _lignes_paquets(outil)} & PAQUETS_DEV) \
        if os.path.exists(outil) else []
    return [
        critere("dépendances directes figées à une version exacte (==)", specs and not non_figees,
                f"non figées={non_figees}"),
        critere("outils de développement séparés des dépendances de l'outil", not dev_dans_outil,
                f"dans requirements.txt : {dev_dans_outil}"),
    ]


def auditer_verrous(racine):
    """Fichiers verrouillés : TOUTES les dépendances (transitives comprises), chacune
    avec au moins une empreinte SHA-256."""
    verrous = sorted(glob.glob(os.path.join(racine, "requirements*.lock")))
    sans_empreinte, nb = [], 0
    for v in verrous:
        texte = open(v, encoding="utf-8").read().replace("\\\n", " ")
        for ligne in texte.splitlines():
            ligne = ligne.strip()
            if not ligne or ligne.startswith("#") or ligne.startswith("-"):
                continue
            nb += 1
            if "--hash=sha256:" not in ligne:
                sans_empreinte.append(f"{os.path.basename(v)}:{ligne.split()[0]}")
    return [
        critere("fichier verrouillé (versions de TOUTES les dépendances, transitives comprises)",
                verrous, f"verrous={[os.path.basename(v) for v in verrous]}"),
        critere("empreinte SHA-256 sur chaque paquet verrouillé", verrous and nb and not sans_empreinte,
                f"paquets={nb} sans empreinte={sans_empreinte[:5]}"),
    ]


def composants_sbom(chemin):
    d = json.load(open(chemin, encoding="utf-8"))
    return {(c["name"].lower().replace("_", "-"), c.get("version")) for c in d.get("components", [])}


def paquets_verrou(chemin):
    texte = open(chemin, encoding="utf-8").read()
    return {(m.group(1).lower().replace("_", "-"), m.group(2))
            for m in re.finditer(r"^([A-Za-z0-9_.\-]+)==([^\s\\;]+)", texte, re.M)}


def auditer_sbom(racine):
    sboms = sorted(glob.glob(os.path.join(racine, "sbom", "*.cdx.json")))
    verrou = os.path.join(racine, "requirements.lock")
    if not sboms:
        return [critere("SBOM CycloneDX versionné et conforme au verrou de l'outil", False, "aucun SBOM")]
    if not os.path.exists(verrou):
        return [critere("SBOM CycloneDX versionné et conforme au verrou de l'outil", False,
                        "pas de requirements.lock pour le recouper")]
    s, v = composants_sbom(sboms[0]), paquets_verrou(verrou)
    return [critere("SBOM CycloneDX versionné et conforme au verrou de l'outil", s == v,
                    f"SBOM={len(s)} verrou={len(v)} écarts={sorted(s ^ v)[:4]}")]


def auditer_ci(racine):
    chemin = os.path.join(racine, ".github", "workflows", "ci.yml")
    texte = open(chemin, encoding="utf-8").read() if os.path.exists(chemin) else ""
    uses = re.findall(r"uses:\s*([^\s#]+)", texte)
    non_figees = [u for u in uses if not re.search(r"@[0-9a-f]{40}$", u)]
    return [
        critere("CI : installation depuis le verrou avec empreintes exigées",
                "--require-hashes" in texte and ".lock" in texte, "présent" if "--require-hashes" in texte else "absent"),
        critere("CI : audit des vulnérabilités connues à chaque poussée", "pip-audit" in texte or "pip_audit" in texte,
                "présent" if "pip-audit" in texte or "pip_audit" in texte else "absent"),
        critere("CI : actions GitHub figées par empreinte de commit (40 caractères)", uses and not non_figees,
                f"non figées={non_figees}"),
    ]


def auditer_images(racine):
    """Images DÉPLOYÉES par l'outil (pas les cibles du labo ni les bancs) : figées par
    empreinte (@sha256:...), pas seulement par étiquette, qu'un registre peut déplacer."""
    textes = []
    for f in ("docker-compose.yml", os.path.join("scripts", "demo_continue.sh")):
        p = os.path.join(racine, f)
        if os.path.exists(p):
            textes.append(open(p, encoding="utf-8").read())
    refs = set()
    for t in textes:
        for img in IMAGES_OUTIL:
            refs |= set(re.findall(rf"(?<![\w/-]){re.escape(img)}:[\w.\-]+(?:@sha256:[0-9a-f]{{64}})?", t))
    non_figees = sorted(r for r in refs if "@sha256:" not in r)
    return [critere("images Docker de l'outil figées par empreinte (@sha256)", refs and not non_figees,
                    f"non figées={non_figees}")]


def auditer_vulnerabilites(racine, rapports):
    """Vulnérabilités UNIQUES (pip-audit peut lister deux fois le même avis) non
    couvertes par le registre des risques acceptés."""
    if not rapports:
        return [critere("aucune vulnérabilité connue non acceptée", False, "aucun rapport pip-audit fourni")]
    registre = os.path.join(racine, "chaine_appro", "vulnerabilites_acceptees.yml")
    acceptees = {}
    if os.path.exists(registre):
        for e in (yaml.safe_load(open(registre, encoding="utf-8")) or {}).get("acceptees", []):
            # Une acceptation sans justification ni date de réexamen ne compte pas.
            if e.get("justification") and e.get("reexamen"):
                acceptees[e["id"]] = e
    trouvees = set()
    for r in rapports:
        # Rapport absent ou illisible (pip-audit sans réseau, par exemple) : on ne
        # conclut JAMAIS « aucune vulnérabilité » faute de mesure.
        try:
            deps = json.load(open(r, encoding="utf-8")).get("dependencies", [])
        except (OSError, ValueError):
            return [critere("aucune vulnérabilité connue non acceptée (registre justifié et daté)", False,
                            f"rapport pip-audit absent ou illisible : {r}")]
        for dep in deps:
            for v in dep.get("vulns", []):
                trouvees.add((dep["name"].lower(), dep["version"], v["id"]))
    restantes = sorted(t for t in trouvees if t[2] not in acceptees)
    return [critere("aucune vulnérabilité connue non acceptée (registre justifié et daté)", not restantes,
                    f"uniques={len(trouvees)} acceptées={len(trouvees) - len(restantes)} restantes={restantes}")]


def main():
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--racine", default=os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
    p.add_argument("--pip-audit", nargs="*", default=[])
    p.add_argument("--sortie")
    p.add_argument("--exiger", action="store_true",
                   help="code de sortie 1 si un critère n'est pas satisfait (CI)")
    a = p.parse_args()
    res = (auditer_declarations(a.racine) + auditer_verrous(a.racine) + auditer_sbom(a.racine)
           + auditer_ci(a.racine) + auditer_images(a.racine) + auditer_vulnerabilites(a.racine, a.pip_audit))
    for r in res:
        print(f"[{'OK ' if r['ok'] else 'NON'}] {r['critere']} ({r['detail']})")
    n = sum(r["ok"] for r in res)
    print(f"\nscore : {n}/{len(res)} critères satisfaits")
    if a.sortie:
        json.dump({"satisfaits": n, "total": len(res), "criteres": res},
                  open(a.sortie, "w", encoding="utf-8"), ensure_ascii=False, indent=1)
    return 1 if a.exiger and n < len(res) else 0


if __name__ == "__main__":
    sys.exit(main())
