"""
M10.3 : garde-fou du durcissement du déploiement. La CI échoue si une modification
réintroduit un défaut mesuré en score A (Neo4j root, disque inscriptible, capacités,
mot de passe de repli, Zeek sans plafond...). Seuls les critères lisibles dans le DÉPÔT
sont testés ici (pas .env, propre à chaque machine, ni le conteneur en marche).
"""

import os
import sys

RACINE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(RACINE, "scripts"))
import audit_deploiement as audit       # noqa: E402


def _rouges(criteres):
    return [c["critere"] for c in criteres if not c["ok"]]


def test_neo4j_durci():
    assert _rouges(audit.auditer_neo4j(RACINE)) == []


def test_zeek_durci_sauf_root_assume():
    # Seule exception admise : Zeek root (capture refusée à un compte ordinaire, M10.3).
    assert _rouges(audit.auditer_zeek(RACINE)) == ["zeek : utilisateur non root"]


def test_aucun_mot_de_passe_de_repli_dans_le_code(tmp_path):
    # .env absent ici : seuls comptent les critères sur le code.
    res = audit.auditer_secrets(RACINE, str(tmp_path / "absent.env"))
    code = [c for c in res if c["critere"].startswith("code :")]
    assert code and all(c["ok"] for c in code), code


def test_l_auditeur_voit_un_repli(tmp_path):
    # Contrôle de l'auditeur lui-même : un mot de passe de repli DOIT être signalé.
    (tmp_path / "scripts").mkdir()
    (tmp_path / "scripts" / "x.sh").write_text('P="${NEO4J_PASSWORD:-change-me-in-env-file}"\n')
    res = audit.auditer_secrets(str(tmp_path), str(tmp_path / "absent.env"))
    assert any(c["critere"].startswith("code :") and not c["ok"] for c in res)
