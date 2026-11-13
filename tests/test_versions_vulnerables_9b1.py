"""
9B.1 : version vulnérable CONNUE, sur l'extrait OSV versionné
(datasets/osv-mcp/extrait.json.gz). Une CVE n'est posée sur un constat que si
le produit ET sa version sont identifiés ; sinon, elle n'est qu'un exemple de
la classe (description). Aucune règle propre à un produit.
"""

import constats as k
import versions_vulnerables as v

BASE = v.charger()
PRODUIT = ("npm", "@cyanheads/git-mcp-server")   # fiche réelle GHSA-3q26-f695-pp76


def ids(version):
    return {f["id"] for f, _m in v.vulnerabilites(*PRODUIT, version, BASE)}


def test_extrait_present_et_sources_verifiees():
    assert BASE is not None
    for (_e, _p), lst in BASE["par_paquet"].items():
        for fi, _a in lst:
            assert fi["licence"] != "NON VÉRIFIÉE"


def test_frontiere_de_version_pour_une_fiche():
    assert "GHSA-3q26-f695-pp76" in ids("2.1.4")
    assert "GHSA-3q26-f695-pp76" not in ids("2.1.5")   # version corrigée


def test_identification_exacte_et_ambiguite():
    assert v.identifier_produit("@cyanheads/git-mcp-server", BASE) == PRODUIT
    # Cas réel M9.6 (s35) : deux paquets portent ce nom -> pas d'identification.
    assert v.identifier_produit("comfyui-mcp", BASE) is None
    assert v.identifier_produit("sentinel-target-mcp-2026", BASE) is None
    assert v.identifier_produit("", BASE) is None


def test_severite():
    assert v.severite({"id": "MAL-2026-1", "severite_declaree": None}) == "CRITIQUE"
    assert v.severite({"id": "GHSA-x", "severite_declaree": "HIGH"}) == "HAUTE"
    assert v.severite({"id": "PYSEC-x", "severite_declaree": None}) == "MOYENNE"


def _requete():
    return {"type": "AUTH_ABSENTE", "resultat": "ACCEPTE", "methode": "tools/list",
            "code_http": 200, "serveur_ip": "172.20.10.48", "serveur_port": 6413,
            "client_ip": "172.20.30.239", "client_port": 40001,
            "timestamp": "2026-11-13T10:00:00+00:00", "exemple_classe_cve": "CVE-2025-49596"}


def _identite(version):
    return {"evenement": "IDENTITE_SERVEUR", "timestamp": "2026-11-13T10:00:00+00:00",
            "serveur_ip": "172.20.10.48", "serveur_port": 6413, "client_ip": "172.20.30.239",
            "client_port": 40001, "nom": "@cyanheads/git-mcp-server", "version": version}


def test_constat_generique_sans_cve_mais_exemple_de_classe():
    c = [x for x in k.construire([_requete()], base_vuln=BASE) if x["probleme"] == "ACCES_SANS_AUTH"][0]
    assert c["cve"] is None and "CVE-2025-49596" in c["exemple_de_la_classe"]


def test_constat_version_vulnerable_avec_cve_reelle():
    c = {x["probleme"]: x for x in k.construire([_requete()], [_identite("2.1.4")], base_vuln=BASE)}
    vv = c["VERSION_VULNERABLE_CONNUE"]
    assert "CVE-2025-53107" in vv["cve"] and vv["categorie"] == "constat"
    assert "ANNONCÉE" in vv["justification"][0] and "déclarative" in vv["justification"][0]
    assert all(x["source"] and x["licence"] for x in vv["vulnerabilites"])
    corrige = {x["probleme"] for x in k.construire([_requete()], [_identite("2.1.5")], base_vuln=BASE)}
    assert "VERSION_VULNERABLE_CONNUE" not in corrige
    sans_base = {x["probleme"] for x in k.construire([_requete()], [_identite("2.1.4")], base_vuln=None)}
    assert "VERSION_VULNERABLE_CONNUE" not in sans_base
