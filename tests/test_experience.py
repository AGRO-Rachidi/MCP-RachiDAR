"""Expérience utilisateur (audit B du 2026-12-10) : ce qu'un débutant rencontre en premier."""

import importlib.machinery
import importlib.util
import json
import os
import re
import shutil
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
    """La commande ./mcp-rachidar, qui n'écrit que dans un dossier jetable."""
    chemin = os.path.join(RACINE, "mcp-rachidar")
    chargeur = importlib.machinery.SourceFileLoader("cli_mcp_rachidar", chemin)
    monkeypatch.setattr(sys, "dont_write_bytecode", True)
    m = importlib.util.module_from_spec(importlib.util.spec_from_loader("cli_mcp_rachidar", chargeur))
    chargeur.exec_module(m)
    logs = tmp_path / "logs"
    monkeypatch.setattr(m, "LOGS", str(logs))
    monkeypatch.setattr(m, "ALERTES", str(logs / "mcp-rachidar.log"))
    monkeypatch.setattr(m, "GRAPHE", str(logs / "mcp-graph.log"))
    monkeypatch.setattr(m, "MA_POLITIQUE", str(tmp_path / "ma_politique.yml"))
    # Tout ce que la commande écrit va dans le dossier jetable, journal de sécurité compris.
    monkeypatch.setattr(m, "ORIGINE", str(logs / "origine.json"))
    monkeypatch.setattr(m, "LOGS_DEMO", str(logs / "demo"))
    monkeypatch.setenv("MCP_RACHIDAR_JOURNAL_SECURITE", str(logs / "securite.jsonl"))
    return m


def appeler(m, monkeypatch, *args):
    monkeypatch.setattr(sys, "argv", ["mcp-rachidar", *args])
    return m.main()


# --- .env --------------------------------------------------------------------------

def test_env_lu_sans_ecraser(tmp_path, monkeypatch):
    f = tmp_path / ".env"
    f.write_text('# note\nexport UX_A="un=deux"\nUX_B=fichier\nUX_VIDE=\npas une ligne\n')
    f.chmod(0o600)
    monkeypatch.delenv("MCP_RACHIDAR_SANS_ENV")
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
    assert (tmp_path / "logs" / "archives" / archive / "mcp-rachidar.log").read_text() == premier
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
    f = tmp_path / "logs" / "mcp-rachidar-constats-evenements.log"
    avant = f.read_text()
    assert avant and all(json.loads(x)["source"] == "mcp-rachidar" for x in avant.splitlines())
    assert appeler(cli, monkeypatch, "siem") == 0 and f.read_text() == avant


def test_commande_executable_par_le_python_du_systeme():
    """Avant toute installation, l'aide doit marcher (bibliothèque standard seule)."""
    assert os.access(os.path.join(RACINE, "mcp-rachidar"), os.X_OK)
    r = subprocess.run([sys.executable, "-I", os.path.join(RACINE, "mcp-rachidar")],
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
    assert len(onglets) == 9 and set(onglets) == {"button"}
    # Le style vit dans theme.css depuis les thèmes (2026-12-15).
    assert ":focus-visible" in lire("dashboard", "static", "theme.css")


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
    source = lire("mcp-rachidar")
    for doc in ("README.md", "docs/GUIDE_UTILISATEUR.md", "docs/WAZUH.md"):
        for c in re.findall(r"\./mcp-rachidar ([a-z][a-z-]+)", lire(*doc.split("/"))):
            assert f'"{c}"' in source, (doc, c)


def test_cibles_vulnerables_jamais_demarrees_par_defaut():
    services = yaml.safe_load(lire("docker-compose.yml"))["services"]
    assert [n for n, s in services.items() if not s.get("profiles")] == ["neo4j"]


# --- Icône du bureau : tout lancer d'un double-clic (demande d'AGRO, 2026-12-15) ----------

def test_icone_valide_et_chemins_absolus(cli, tmp_path):
    contenu = cli.contenu_icone()
    assert "Terminal=false" in contenu and "Actions=motdepasse;arreter;" in contenu
    # Un double-clic ne passe pas par le terminal : chemins absolus obligatoires.
    for ligne in contenu.splitlines():
        if ligne.startswith(("Exec=", "Icon=")):
            assert os.path.isabs(ligne.split("=", 1)[1].split('"')[1 if '"' in ligne else 0])
    assert os.path.exists(os.path.join(RACINE, "dashboard", "static", "mcp-rachidar.svg"))
    if shutil.which("desktop-file-validate"):
        f = tmp_path / "mcp-rachidar.desktop"
        f.write_text(contenu)
        r = subprocess.run(["desktop-file-validate", str(f)], capture_output=True, text=True)
        assert r.returncode == 0, r.stdout + r.stderr


def test_icone_installee_puis_retiree_sans_rien_laisser(cli, monkeypatch, tmp_path):
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.setenv("XDG_DATA_HOME", str(tmp_path / "donnees"))
    monkeypatch.setattr(cli, "_emplacements_icone",
                        lambda: [str(tmp_path / "donnees" / "applications" / cli.NOM_ICONE)])
    assert appeler(cli, monkeypatch, "icone") == 0
    f = tmp_path / "donnees" / "applications" / cli.NOM_ICONE
    assert f.exists() and stat.S_IMODE(f.stat().st_mode) == 0o755
    assert appeler(cli, monkeypatch, "icone", "retirer") == 0
    assert not f.exists()


def test_arreter_ne_touche_jamais_un_autre_programme(cli, monkeypatch, tmp_path):
    # Le PID enregistré désigne ici pytest lui-même, pas le tableau de bord : refus.
    pid = tmp_path / "tableau.pid"
    pid.write_text(str(os.getpid()))
    monkeypatch.setattr(cli, "PID_TABLEAU", str(pid))
    tues = []
    monkeypatch.setattr(os, "kill", lambda *a: tues.append(a))
    assert cli._pid_du_tableau() is None
    assert appeler(cli, monkeypatch, "arreter") == 0
    assert tues == []


def test_lancer_demarre_puis_ouvre_le_navigateur(cli, monkeypatch, tmp_path):
    monkeypatch.setattr(cli, "comptes", lambda: ["agro"])
    monkeypatch.setattr(cli, "PID_TABLEAU", str(tmp_path / "tableau.pid"))
    monkeypatch.setattr(cli, "JOURNAL_TABLEAU", str(tmp_path / "tableau.log"))
    monkeypatch.setattr(cli, "_adresse_tableau", lambda: ("http://127.0.0.1:5999", 5999))
    reponses = iter([False, False, True, True])          # pas lancé, puis prêt
    monkeypatch.setattr(cli, "_repond", lambda h, p: next(reponses))
    lances = []

    class Faux:
        pid = 4242

        def __init__(self, cmd, **kw):
            lances.append(cmd)

        def poll(self):
            return None
    monkeypatch.setattr(cli.subprocess, "Popen", Faux)
    monkeypatch.setattr(cli.shutil, "which", lambda n: "/usr/bin/xdg-open" if n == "xdg-open" else None)
    monkeypatch.setattr("time.sleep", lambda s: None)
    assert appeler(cli, monkeypatch, "lancer") == 0
    assert lances[0][-1].endswith(os.path.join("dashboard", "app.py"))
    assert lances[1] == ["/usr/bin/xdg-open", "http://127.0.0.1:5999"]
    assert (tmp_path / "tableau.pid").read_text() == "4242"


# --- Thèmes (demande d'AGRO, 2026-12-15) ----------------------------------------------

def _variables(css, selecteur):
    bloc = css.split(selecteur, 1)[1].split("}", 1)[0]
    return dict(re.findall(r"--([a-z0-9-]+):\s*(#[0-9A-Fa-f]{6})", bloc))


def _contraste(a, b):
    def lum(h):
        c = [int(h[i:i + 2], 16) / 255 for i in (1, 3, 5)]
        c = [v / 12.92 if v <= 0.03928 else ((v + 0.055) / 1.055) ** 2.4 for v in c]
        return 0.2126 * c[0] + 0.7152 * c[1] + 0.0722 * c[2]
    x, y = lum(a), lum(b)
    return (max(x, y) + 0.05) / (min(x, y) + 0.05)


@pytest.mark.parametrize("theme", ["clair", "sombre", "nuit", "sable", "contraste"])
def test_chaque_theme_reste_lisible(theme):
    """Norme WCAG 2.1 AA : 4,5:1 pour le texte. Un thème joli mais illisible est refusé."""
    css = lire("dashboard", "static", "theme.css")
    v = _variables(css, f'[data-theme="{theme}"]' if theme != "clair" else ':root, [data-theme="clair"]')
    for texte in ("texte", "texte-2", "texte-doux", "accent-texte"):
        assert _contraste(v[texte], v["surface"]) >= 4.5, (theme, texte)
        assert _contraste(v[texte], v["fond"]) >= 4.5, (theme, texte)
    assert _contraste(v["sur-accent"], v["accent"]) >= 4.5, (theme, "bouton")
    for sev in ("critique", "haute", "moyenne", "ok", "violet"):
        assert _contraste(v[sev], v[sev + "-fond"]) >= 4.5, (theme, sev)


def test_choix_d_apparence_verifies_et_jamais_colles_dans_le_css():
    js = lire("dashboard", "static", "theme.js")
    assert "/^#[0-9a-fA-F]{6}$/" in js and "THEMES.includes" in js and "TAILLES.includes" in js
    assert "innerHTML" not in js and "cssText" not in js and "insertRule" not in js
    for page in ("index.html", "connexion.html"):
        html = lire("dashboard", "templates", page)
        assert "filename='theme.js'" in html and "filename='theme.css'" in html


def test_aucune_fenetre_hors_de_l_icone(cli, monkeypatch, tmp_path):
    """Sans --fenetre (tests, scripts, terminal), jamais de fenêtre sur l'écran de l'utilisateur."""
    monkeypatch.setattr(cli, "PID_TABLEAU", str(tmp_path / "absent.pid"))
    appels = []
    monkeypatch.setattr(cli.subprocess, "call", lambda cmd, **k: appels.append(cmd) or 0)
    monkeypatch.setattr(cli.shutil, "which", lambda n: "/usr/bin/" + n)
    assert appeler(cli, monkeypatch, "arreter") == 0
    assert not any("zenity" in str(c) for c in appels)
    assert appeler(cli, monkeypatch, "arreter", "--fenetre") == 0
    assert any("zenity" in str(c) for c in appels)


# --- Rapport « humain » du 2026-12-15 (mesures/m11/pentest/rapport_humain.md) -----------

def test_h5_la_demo_ne_range_jamais_une_vraie_analyse(cli, monkeypatch, tmp_path):
    assert appeler(cli, monkeypatch, "analyser", cli.EXEMPLE) == 0
    vrai = open(cli.ALERTES, encoding="utf-8").read()
    assert cli.lire_origine()["source"] == "analyse"
    assert appeler(cli, monkeypatch, "demo") == 0
    assert open(os.path.join(str(tmp_path), "logs", "mcp-rachidar.log"), encoding="utf-8").read() == vrai
    assert not os.path.exists(os.path.join(str(tmp_path), "logs", "archives"))
    assert os.path.getsize(os.path.join(str(tmp_path), "logs", "demo", "mcp-rachidar.log")) > 0


def test_h1_actions_en_ligne_de_commande_tracees_et_scellees(cli, monkeypatch, tmp_path, capsys):
    monkeypatch.setenv("FLASK_SECRET_KEY", "cle-de-test")
    assert appeler(cli, monkeypatch, "analyser", cli.EXEMPLE) == 0
    journal = tmp_path / "logs" / "securite.jsonl"
    assert '"analyse"' in journal.read_text(encoding="utf-8")
    capsys.readouterr()
    assert appeler(cli, monkeypatch, "journal", "verifier") == 0
    journal.write_text(journal.read_text(encoding="utf-8").replace("remplacement", "ajout"), encoding="utf-8")
    assert appeler(cli, monkeypatch, "journal", "verifier") == 1
    assert "ALTÉRÉ" in capsys.readouterr().out


def test_h20_rien_trouve_ne_veut_pas_dire_rien_a_trouver(cli, capsys):
    cli.afficher_constats([])
    sortie = capsys.readouterr().out
    assert "chiffré" in sortie and "stdio" in sortie and "n'arrive pas jusqu'à ce capteur" in sortie


def test_mot_de_passe_oublie_depuis_la_machine(cli, tmp_path, monkeypatch, capsys):
    """Le propriétaire de l'installation choisit un nouveau mot de passe, sans l'ancien."""
    import getpass
    sys.path.insert(0, os.path.join(RACINE, "dashboard"))
    import securite
    fichier = str(tmp_path / "comptes.json")
    monkeypatch.setenv("MCP_RACHIDAR_COMPTES", fichier)
    securite.Comptes(fichier).ajouter("awa", "ancien-mot-de-passe", "administrateur")
    saisies = iter(["nouveau-mot-de-passe", "autre-chose-du-tout"])
    monkeypatch.setattr(getpass, "getpass", lambda _t="": next(saisies))
    assert appeler(cli, monkeypatch, "mot-de-passe") != 0              # saisies différentes : rien
    assert securite.Comptes(fichier).verifier("awa", "ancien-mot-de-passe", "127.0.0.1")
    monkeypatch.setattr(getpass, "getpass", lambda _t="": "nouveau-mot-de-passe")
    assert appeler(cli, monkeypatch, "mot-de-passe") == 0
    assert securite.Comptes(fichier).verifier("awa", "nouveau-mot-de-passe", "127.0.0.1") == "administrateur"
    sortie = capsys.readouterr().out
    assert "code de secours" in sortie and "nouveau-mot-de-passe" not in sortie
