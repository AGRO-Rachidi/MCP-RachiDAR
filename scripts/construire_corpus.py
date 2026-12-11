#!/usr/bin/env python3
"""
MCP-RachiDAR : assemblage du jeu de données public mcp-rachidar-corpus-v1.

Pourquoi un script : un jeu de données publié doit pouvoir être reconstruit
et vérifié. Ce script part des captures réelles et de leurs étiquettes
(produites par scripts/generer_trafic_*.sh), ajoute à chaque flux son
contexte (capture, époque du protocole, rôle de la cible, CVE ou scénario),
écrit un fichier d'étiquettes unique et la liste des empreintes SHA-256.

Il ne fabrique aucune donnée : il recopie et annote. Les journaux Zeek sont
produits séparément par scripts/generer_logs_zeek.sh (voir generer.sh du
corpus).

Usage : python3 scripts/construire_corpus.py
"""

import csv
import hashlib
import os
import shutil

RACINE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
CORPUS = os.path.join(RACINE, "datasets", "mcp-rachidar-corpus-v1")
FIXTURES = os.path.join(RACINE, "tests", "fixtures")

# capture du corpus -> (fixture source, époque du protocole)
CAPTURES = {
    "heritee-sans-etat": ("demo-mcp", "heritee (2025-06-18, initialize, sans session)"),
    "heritee-session-pinot": ("pinot", "heritee (2025-06-18, initialize, Mcp-Session-Id)"),
    "moderne-2026-07-28": ("mcp-2026", "moderne (2026-07-28, sans état, en-têtes Mcp-*)"),
    "heritee-inspector-cve-2025-49596": ("inspector", "heritee (proxy MCP Inspector, port 6277, sans session)"),
}

# Rôle de chaque cible dans le protocole expérimental.
ROLES = {
    "sentinel-target-dnsrebind-vuln": "vulnerable (SDK TypeScript 1.23.0)",
    "sentinel-target-dnsrebind-patched": "temoin corrige (SDK TypeScript 1.24.0)",
    "sentinel-target-pinot-vuln": "vulnerable (mcp-pinot-server 3.0.1)",
    "sentinel-target-mcp-2026": "temoin conforme (SDK Python mcp 2.3.0)",
    "sentinel-target-mcp-2026-nonconforme": "non conforme (cible minimale du labo)",
    "sentinel-target-inspector-vuln": "vulnerable (MCP Inspector 0.13.0)",
    "sentinel-target-inspector-patched": "temoin corrige (MCP Inspector 0.14.1)",
}


def cve_ou_scenario(capture, ligne):
    """Rattache chaque flux à une CVE ou à un scénario nommé.

    Règle : une CVE n'est citée que si la cible est réellement le composant
    vulnérable concerné ; sinon on nomme la classe de comportement observée.
    """
    classe, cible = ligne["classe"], ligne["cible"]
    if classe == "sain":
        return "sain"
    if capture == "heritee-session-pinot":
        return "CVE-2026-49257"
    if classe == "attaque_rebinding":
        return ("CVE-2025-66414" if cible == "sentinel-target-dnsrebind-vuln"
                else "rebinding-dns-tentative")
    return {
        "exposition_sans_auth": "absence-authentification",
        "benin_host_interne": "faux-positif-host-interne",
        "attaque_desync": "desynchronisation-en-tete-corps",
        "outil_hors_politique": "politique-outil-non-autorise",
        "version_heritee": "politique-version-obsolete",
    }.get(classe, classe)


def sha256(chemin):
    h = hashlib.sha256()
    with open(chemin, "rb") as f:
        for bloc in iter(lambda: f.read(65536), b""):
            h.update(bloc)
    return h.hexdigest()


def main():
    os.makedirs(os.path.join(CORPUS, "captures"), exist_ok=True)
    lignes_sortie = []
    for capture, (source, epoque) in CAPTURES.items():
        shutil.copyfile(os.path.join(FIXTURES, f"{source}.pcap"),
                        os.path.join(CORPUS, "captures", f"{capture}.pcap"))
        with open(os.path.join(FIXTURES, f"{source}.labels.csv"), encoding="utf-8") as f:
            for l in csv.DictReader(f):
                lignes_sortie.append({
                    "capture": f"captures/{capture}.pcap",
                    "epoque_protocole": epoque,
                    "scenario": l["scenario"],
                    "cible": l["cible"],
                    "role_cible": ROLES.get(l["cible"], "inconnu"),
                    "ip_serveur_port": l["port_serveur"],
                    "ip_client": l["ip_client"],
                    "port_client": l["port_client"],
                    "code_http": l["code_http"],
                    "classe": l["classe"],
                    "cve_ou_scenario": cve_ou_scenario(capture, l),
                    "alertes_attendues": l["alertes_attendues"],
                    "alertes_politique_attendues": l["alertes_politique_attendues"],
                    "description": l["description"],
                })
    champs = list(lignes_sortie[0].keys())
    champs[champs.index("ip_serveur_port")] = "port_serveur"
    with open(os.path.join(CORPUS, "etiquettes.csv"), "w", encoding="utf-8", newline="") as f:
        w = csv.writer(f)
        w.writerow(champs)
        for l in lignes_sortie:
            w.writerow(l.values())

    # Empreintes de tout le corpus (hors le fichier d'empreintes lui-même).
    fichiers = []
    for racine, _d, noms in os.walk(CORPUS):
        for n in noms:
            if n != "SHA256SUMS":
                fichiers.append(os.path.relpath(os.path.join(racine, n), CORPUS))
    with open(os.path.join(CORPUS, "SHA256SUMS"), "w", encoding="utf-8") as f:
        for rel in sorted(fichiers):
            f.write(f"{sha256(os.path.join(CORPUS, rel))}  {rel}\n")
    print(f"[corpus] {len(lignes_sortie)} flux étiquetés, {len(fichiers)} fichiers empreints")


if __name__ == "__main__":
    main()
