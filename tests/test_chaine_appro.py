"""
M10.5 : garde-fou de la chaîne d'approvisionnement. La CI échoue si une modification
fait reculer un critère mesuré en score B : dépendance non figée, outil de
développement mêlé à l'outil, paquet verrouillé sans empreinte, SBOM qui ne
correspond plus au verrou, action GitHub ou image Docker non figée par empreinte.
Le critère « vulnérabilités » est vérifié par l'étape pip-audit de la CI (réseau).
"""

import json
import os
import sys

RACINE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(RACINE, "scripts"))
import audit_chaine as ac        # noqa: E402

import yaml                      # noqa: E402


def _rouges(criteres):
    return [c["critere"] + " : " + c["detail"] for c in criteres if not c["ok"]]


def test_declarations_figees_et_separees():
    assert _rouges(ac.auditer_declarations(RACINE)) == []


def test_verrous_avec_empreintes():
    assert _rouges(ac.auditer_verrous(RACINE)) == []


def test_sbom_conforme_au_verrou():
    # Rappel : après toute modification de requirements.lock, régénérer le SBOM
    # (procédure : docs/CHAINE_APPROVISIONNEMENT.md).
    assert _rouges(ac.auditer_sbom(RACINE)) == []


def test_ci_et_images_figees():
    assert _rouges(ac.auditer_ci(RACINE) + ac.auditer_images(RACINE)) == []


def test_registre_bien_forme():
    registre = yaml.safe_load(open(os.path.join(RACINE, "chaine_appro", "vulnerabilites_acceptees.yml"),
                                   encoding="utf-8"))
    for e in registre["acceptees"]:
        assert e["justification"].strip() and e["reexamen"] and e["source"].startswith("https://"), e["id"]


def test_l_auditeur_refuse_ce_qu_il_doit_refuser(tmp_path):
    # Contrôle de l'auditeur : il DOIT voir les défauts du score A.
    (tmp_path / "requirements.txt").write_text("pytest>=8.0\nflask==3.1.3\n")
    (tmp_path / "requirements.lock").write_text("flask==3.1.3\n")       # sans empreinte
    rouges = _rouges(ac.auditer_declarations(str(tmp_path)) + ac.auditer_verrous(str(tmp_path)))
    assert any("figées" in r for r in rouges) and any("séparés" in r for r in rouges)
    assert any("empreinte" in r for r in rouges)
    # Rapport pip-audit absent : jamais « aucune vulnérabilité » faute de mesure.
    assert not ac.auditer_vulnerabilites(str(tmp_path), [str(tmp_path / "absent.json")])[0]["ok"]
    # Vulnérabilité non enregistrée : refusée ; enregistrée sans date : refusée aussi.
    rapport = tmp_path / "a.json"
    rapport.write_text(json.dumps({"dependencies": [{"name": "x", "version": "1",
                                                     "vulns": [{"id": "PYSEC-0"}]}]}))
    (tmp_path / "chaine_appro").mkdir()
    (tmp_path / "chaine_appro" / "vulnerabilites_acceptees.yml").write_text(
        "acceptees:\n  - id: PYSEC-0\n    justification: x\n")
    assert not ac.auditer_vulnerabilites(str(tmp_path), [str(rapport)])[0]["ok"]


def test_verrou_ci_aligne_sur_celui_de_l_outil():
    """La CI doit tester EXACTEMENT les versions que l'utilisateur installe (écart idna
    3.20 / 3.21 constaté le 2026-12-08)."""
    outil = ac.paquets_verrou(os.path.join(RACINE, "requirements.lock"))
    ci = ac.paquets_verrou(os.path.join(RACINE, "requirements-ci.lock"))
    assert outil and outil <= ci, sorted(outil - ci)


def test_ajouter_empreintes_refuse_une_ligne_non_figee():
    import ajouter_empreintes as ae
    import pytest
    faux = lambda nom, version: ["a" * 64]                        # noqa: E731 (pas de réseau)
    assert "--hash=sha256:" + "a" * 64 in ae.verrouiller("x==1.0\n    # via y\n", faux)
    with pytest.raises(SystemExit):
        ae.verrouiller("x>=1.0\n", faux)
