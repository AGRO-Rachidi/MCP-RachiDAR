"""Expérience utilisateur (audit B du 2026-12-10) : ce qu'un débutant rencontre en premier."""

import importlib.machinery
import importlib.util
import json
import os
import re
import stat
import subprocess
import sys

import pytest
import yaml

RACINE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(RACINE, "analyzer"))

import constats                       # noqa: E402
import env_local                      # noqa: E402
import que_faire                      # noqa: E402
import verifier_politique as vp       # noqa: E402
from politique import Politique       # noqa: E402


def lire(*chemin):
    with open(os.path.join(RACINE, *chemin), encoding="utf-8") as f:
        return f.read()


@pytest.fixture
def cli(tmp_path, monkeypatch):
    """La commande ./mcp-sentinel, qui n'écrit que dans un dossier jetable."""
    chemin = os.path.join(RACINE, "mcp-sentinel")
    chargeur = importlib.machinery.SourceFileLoader("cli_mcp_sentinel", chemin)
    monkeypatch.setattr(sys, "dont_write_bytecode", True)
    m = importlib.util.module_from_spec(importlib.util.spec_from_loader("cli_mcp_sentinel", chargeur))
    chargeur.exec_module(m)
    logs = tmp_path / "logs"
    monkeypatch.setattr(m, "LOGS", str(logs))
    monkeypatch.setattr(m, "ALERTES", str(logs / "mcp-sentinel.log"))
    monkeypatch.setattr(m, "GRAPHE", str(logs / "mcp-graph.log"))
    monkeypatch.setattr(m, "MA_POLITIQUE", str(tmp_path / "ma_politique.yml"))
    return m


def appeler(m, monkeypatch, *args):
    monkeypatch.setattr(sys, "argv", ["mcp-sentinel", *args])
    return m.main()


# --- .env --------------------------------------------------------------------------

def test_env_lu_sans_ecraser(tmp_path, monkeypatch):
    f = tmp_path / ".env"
    f.write_text('# note\nexport UX_A="un=deux"\nUX_B=fichier\nUX_VIDE=\npas une ligne\n')
    f.chmod(0o600)
    monkeypatch.delenv("MCP_SENTINEL_SANS_ENV")
    monkeypatch.delenv("UX_A", raising=False)
    monkeypatch.setenv("UX_B", "ligne de commande")
    env_local.charger(str(f))
    valeur = os.environ.pop("UX_A")
    assert valeur == "un=deux" and os.environ["UX_B"] == "ligne de commande"
    assert "UX_VIDE" not in os.environ


def test_tableau_et_neo4j_chargent_env():
    for f in (("dashboard", "config.py"), ("analyzer", "neo4j_peupler.py")):
        assert "env_local.charger()" in lire(*f)


def test_installer_cree_env_prive_et_ne_l_ecrase_jamais(cli, tmp_path):
    f = str(tmp_path / "env")
    assert cli.preparer_env(f)
    v = env_local.lire(f)
    assert len(v["NEO4J_PASSWORD"]) > 30 and len(v["FLASK_SECRET_KEY"]) > 30
    assert v["NEO4J_PASSWORD"] != v["FLASK_SECRET_KEY"]
    assert stat.S_IMODE(os.stat(f).st_mode) == 0o600
    avant = open(f).read()
    assert not cli.preparer_env(f) and open(f).read() == avant


# --- Politique -----------------------------------------------------------------------

def test_politiques_fournies_sans_erreur():
    for nom in os.listdir(os.path.join(RACINE, "policy")):
        if nom.endswith(".yml") and nom != "ma_politique.yml":
            msgs = vp.verifier_fichier(os.path.join(RACINE, "policy", nom))
            assert not [t for n, t in msgs if n == "ERREUR"], nom


@pytest.mark.parametrize("texte,attendu", [
    ("serveur:\n  - nom: a\n", "serveurs"),
    ("", "vide"),
    ("- a\n", "clé: valeur"),
    ("serveurs:\n\t- nom: a\n", "ligne 2"),
    ("serveurs:\n  - {nom: a, ip: 10.0.0.999}\n", "adresse IP"),
    ("serveurs:\n  - {nom: a, ip: 10.0.0.1, port: '80'}\n", "sans guillemets"),
    ("serveurs:\n  - {nom: a, noms_dns: [localhost]}\n", "JAMAIS reconnu"),
    ("sonde_active: {actif: true, plages_autorisees: [8.8.8.0/24]}\n", "PUBLIQUE"),
    ("frequence: {seuil_appels: 0}\n", "supérieur à zéro"),
])
def test_fautes_de_politique_signalees(tmp_path, texte, attendu):
    f = tmp_path / "p.yml"
    f.write_text(texte)
    erreurs = [t for n, t in vp.verifier_fichier(str(f)) if n == "ERREUR"]
    assert any(attendu in t for t in erreurs), erreurs


def test_chargement_previent(tmp_path, capsys):
    f = tmp_path / "p.yml"
    f.write_text("serveur:\n  - nom: a\n")
    Politique.charger(str(f))
    assert "serveurs" in capsys.readouterr().err


# --- Commande unique -------------------------------------------------------------------

def test_aide_et_faute_de_frappe(cli, monkeypatch, capsys):
    assert appeler(cli, monkeypatch) == 0
    assert "Premiers pas" in capsys.readouterr().out
    assert appeler(cli, monkeypatch, "analise") == 1
    assert "analyser" in capsys.readouterr().out


def test_demo_explique_et_garde_les_anciens_resultats(cli, monkeypatch, capsys, tmp_path):
    assert appeler(cli, monkeypatch, "demo") == 0
    s = capsys.readouterr().out
    assert "sans authentification" in s and "Que faire" in s
    premier = open(cli.ALERTES).read()
    assert appeler(cli, monkeypatch, "demo") == 0
    (archive,) = os.listdir(tmp_path / "logs" / "archives")
    assert (tmp_path / "logs" / "archives" / archive / "mcp-sentinel.log").read_text() == premier
    assert stat.S_IMODE(os.stat(cli.ALERTES).st_mode) == 0o600


def test_fichier_absent_message_clair(cli, monkeypatch, capsys):
    assert appeler(cli, monkeypatch, "analyser", "nulle-part.pcap") == 1
    assert "introuvable" in capsys.readouterr().out


def test_politique_fausse_arrete_avant_l_analyse(cli, monkeypatch):
    with open(cli.MA_POLITIQUE, "w") as f:
        f.write("serveur: []\n")
    with pytest.raises(SystemExit, match="à corriger"):
        appeler(cli, monkeypatch, "analyser", cli.EXEMPLE)


def test_politique_creer_n_ecrase_rien(cli, monkeypatch):
    assert appeler(cli, monkeypatch, "politique", "creer") == 0
    assert appeler(cli, monkeypatch, "politique", "verifier") == 0
    assert appeler(cli, monkeypatch, "politique", "creer") == 1


def test_docteur_donne_un_remede_a_chaque_probleme(cli):
    for etat, constat, remede in cli.diagnostics():
        assert etat == "OK" or remede, constat


def test_siem_n_ecrit_que_les_changements(cli, monkeypatch, tmp_path):
    appeler(cli, monkeypatch, "demo")
    assert appeler(cli, monkeypatch, "siem") == 0
    f = tmp_path / "logs" / "mcp-sentinel-constats-evenements.log"
    avant = f.read_text()
    assert avant and all(json.loads(x)["source"] == "mcp-sentinel" for x in avant.splitlines())
    assert appeler(cli, monkeypatch, "siem") == 0 and f.read_text() == avant


def test_commande_executable_par_le_python_du_systeme():
    """Avant toute installation, l'aide doit marcher (bibliothèque standard seule)."""
    assert os.access(os.path.join(RACINE, "mcp-sentinel"), os.X_OK)
    r = subprocess.run([sys.executable, "-I", os.path.join(RACINE, "mcp-sentinel")],
                       capture_output=True, text=True)
    assert r.returncode == 0 and "installer" in r.stdout


# --- « Que faire ? » -------------------------------------------------------------------

def test_chaque_constat_a_son_aide():
    """Un nouveau constat sans conseil fait échouer ce test."""
    for probleme, (categorie, *_reste) in constats.PROBLEMES.items():
        a = que_faire.aide(probleme)
        if categorie == "inventaire":
            continue                      # pas une alerte : rien à faire
        assert a and a["sens"] and a["etapes"] and a["attention"], probleme


# --- Tableau de bord et documentation ---------------------------------------------------

def test_onglets_utilisables_au_clavier():
    page = lire("dashboard", "templates", "index.html")
    onglets = re.findall(r'<(\w+)[^>]*role="tab"', page)
    assert len(onglets) == 5 and set(onglets) == {"button"}
    assert ":focus-visible" in page


def test_aucune_commande_ni_fichier_inexistant_cite():
    page = lire("dashboard", "templates", "index.html")
    assert "_v2.py" not in page and "_v3.py" not in page
    for doc in ("README.md", "README.fr.md", "SECURITY.md", "PRIVACY.md", "CONTRIBUTING.md",
                "docs/GUIDE_UTILISATEUR.md", "docs/WAZUH.md"):
        texte = lire(*doc.split("/"))
        assert "—" not in texte, f"tiret cadratin dans {doc}"
        for lien in re.findall(r"\]\(([^)#]+)", texte):
            if not lien.startswith("http"):
                cible = os.path.normpath(os.path.join(RACINE, os.path.dirname(doc), lien))
                assert os.path.exists(cible), f"{doc} : lien mort {lien}"


def test_commandes_citees_existent(cli):
    source = lire("mcp-sentinel")
    for doc in ("README.md", "docs/GUIDE_UTILISATEUR.md", "docs/WAZUH.md"):
        for c in re.findall(r"\./mcp-sentinel ([a-z][a-z-]+)", lire(*doc.split("/"))):
            assert f'"{c}"' in source, (doc, c)


def test_cibles_vulnerables_jamais_demarrees_par_defaut():
    services = yaml.safe_load(lire("docker-compose.yml"))["services"]
    assert [n for n, s in services.items() if not s.get("profiles")] == ["neo4j"]
