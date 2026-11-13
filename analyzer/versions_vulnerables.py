#!/usr/bin/env python3
"""
MCP-SENTINEL, 9B.1 : version VULNÉRABLE connue d'un serveur MCP.

Entrée : l'identité ANNONCÉE par le serveur (nom et version : serverInfo, ou
_meta["io.modelcontextprotocol/serverInfo"] en révision 2026-07-28), relevée
par la sonde PCAP (9B.5). Référence : l'extrait OSV versionné
datasets/osv-mcp/extrait.json.gz (scripts/construire_extrait_osv.py).

Règles (consigne du superviseur, décisions 1 et 4) :
  - une CVE n'est posée que si le PRODUIT et sa VERSION sont identifiés ;
  - AUCUNE règle propre à un produit : l'identification est générique, par
    correspondance EXACTE du nom annoncé avec (1) un nom de paquet npm ou PyPI
    d'un serveur du registre, (2) un nom de serveur du registre, ou (3) la
    partie après « @auteur/ » d'UN SEUL paquet ; plusieurs candidats = ambigu =
    pas d'identification ;
  - l'identité est DÉCLARATIVE (« not verified by the protocol ») et mesurée
    inexacte pour 2 serveurs tiers sur 8 en M9.6 (version annoncée différente
    du paquet installé) : le constat le dit.
Plages : SEMVER (npm) calculées ici, sans dépendance ; PyPI : liste explicite des
versions affectées de la fiche, sinon comparaison APPROCHÉE (signalée).
"""

import gzip
import json
import os
import re

CHEMIN_DEFAUT = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
                             "datasets", "osv-mcp", "extrait.json.gz")
SEVERITES = {"LOW": "BASSE", "MODERATE": "MOYENNE", "MEDIUM": "MOYENNE", "HIGH": "HAUTE",
             "CRITICAL": "CRITIQUE"}
_cache = {}


def charger(chemin=CHEMIN_DEFAUT):
    """Base chargée une fois (paresseusement) ; None si l'extrait est absent."""
    if chemin not in _cache:
        if not os.path.exists(chemin):
            _cache[chemin] = None
        else:
            with gzip.open(chemin, "rt", encoding="utf-8") as f:
                d = json.load(f)
            par_paquet = {}
            for fi in d["fiches"]:
                if fi.get("retire"):
                    continue                         # fiche retirée par sa source
                for a in fi["affecte"]:
                    par_paquet.setdefault((a["ecosysteme"], a["paquet"].lower()), []).append((fi, a))
            paquets = {(e, n) for lst in d["correspondance"].values() for e, n in lst}
            _cache[chemin] = {"correspondance": d["correspondance"], "par_paquet": par_paquet,
                              "paquets": paquets, "provenance": d.get("provenance")}
    return _cache[chemin]


def identifier_produit(nom, base):
    """(écosystème, paquet) si le nom annoncé désigne UN seul paquet, sinon None."""
    if not nom or not base:
        return None
    n = nom.strip().lower()
    # Les TROIS correspondances sont réunies avant de conclure : un nom annoncé
    # « comfyui-mcp » désigne aussi bien le paquet « comfyui-mcp » que
    # « @miller-joe/comfyui-mcp » (cas réel de M9.6, s35) ; deux candidats =
    # ambigu = pas d'identification, donc pas de CVE.
    candidats = {(e, p) for e, p in base["paquets"] if p.lower() == n}
    for nom_reg, lst in base["correspondance"].items():
        if nom_reg.lower() == n:
            candidats |= {tuple(x) for x in lst}
    candidats |= {(e, p) for e, p in base["paquets"]
                  if p.startswith("@") and "/" in p and p.split("/", 1)[1].lower() == n}
    return next(iter(candidats)) if len(candidats) == 1 else None


def candidats_produit(nom, base):
    """Tous les candidats (pour expliquer une ambiguïté)."""
    if not nom or not base:
        return set()
    n = nom.strip().lower()
    c = {(e, p) for e, p in base["paquets"] if p.lower() == n}
    for nom_reg, lst in base["correspondance"].items():
        if nom_reg.lower() == n:
            c |= {tuple(x) for x in lst}
    return c | {(e, p) for e, p in base["paquets"]
                if p.startswith("@") and "/" in p and p.split("/", 1)[1].lower() == n}


def _semver(v):
    """Version SemVer -> clé comparable ; None si illisible."""
    m = re.match(r"^v?(\d+)(?:\.(\d+))?(?:\.(\d+))?(?:-([0-9A-Za-z.-]+))?(?:\+.*)?$", str(v).strip())
    if not m:
        return None
    pre = m.group(4)
    # Une préversion précède la version publiée : (1, ...) pour la publiée.
    rang_pre = (1,) if pre is None else (0,) + tuple(
        (0, int(x), "") if x.isdigit() else (1, 0, x) for x in pre.split("."))
    return (int(m.group(1)), int(m.group(2) or 0), int(m.group(3) or 0), rang_pre)


def _dans_plage(cle, evenements, cle_de):
    """Algorithme des plages OSV : introduced / fixed / last_affected, dans l'ordre."""
    affecte = False
    # Ordre des événements par version (la norme ne garantit pas leur ordre) ;
    # « introduced: 0 » (depuis toujours) en tête.
    def rang(ev):
        v = next(iter(ev.values()), None)
        if v == "0":
            return (0,)
        k = cle_de(v)
        return (1, k) if k is not None else (2,)
    for ev in sorted(evenements, key=rang):
        if "introduced" in ev:
            i = ev["introduced"]
            if i == "0" or (cle_de(i) is not None and cle >= cle_de(i)):
                affecte = True
        elif "fixed" in ev and cle_de(ev["fixed"]) is not None and cle >= cle_de(ev["fixed"]):
            affecte = False
        elif "last_affected" in ev and cle_de(ev["last_affected"]) is not None \
                and cle > cle_de(ev["last_affected"]):
            affecte = False
    return affecte


def _approx(v):
    """Comparaison APPROCHÉE (PyPI sans liste de versions) : composantes numériques."""
    nums = re.findall(r"\d+", str(v))
    return tuple(int(x) for x in nums[:4]) if nums else None


def vulnerabilites(ecosysteme, paquet, version, base):
    """Fiches OSV qui touchent CETTE version : [(fiche, mode)] ; mode = exact
    (liste de versions ou SemVer) ou approche (PyPI sans liste)."""
    if not version or not base:
        return []
    sortie = []
    for fi, a in base["par_paquet"].get((ecosysteme, paquet.lower()), []):
        if version in a["versions"]:
            sortie.append((fi, "exact"))
            continue
        for pl in a["plages"]:
            if pl.get("type") == "SEMVER" and _semver(version) is not None:
                if _dans_plage(_semver(version), pl.get("events", []), _semver):
                    sortie.append((fi, "exact"))
                    break
            elif pl.get("type") == "ECOSYSTEM" and not a["versions"] and _approx(version):
                if _dans_plage(_approx(version), pl.get("events", []), _approx):
                    sortie.append((fi, "approche"))
                    break
    return sortie


def severite(fiche):
    if fiche["id"].startswith("MAL-"):
        return "CRITIQUE"                 # paquet malveillant : toute version est en cause
    return SEVERITES.get(str(fiche.get("severite_declaree") or "").upper(), "MOYENNE")
