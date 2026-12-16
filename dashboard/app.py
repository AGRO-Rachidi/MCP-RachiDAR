#!/usr/bin/env python3
"""
MCP-RachiDAR, Couche 5 : Dashboard SOAR (v2)

Améliorations v2 :
- Configuration centralisée via config.py (plus de credentials dans le code)
- Route /api/health : vérification santé du système
- Route /api/version : métadonnées de l'outil
- Route /api/export/alertes.csv : export CSV des alertes pour reproductibilité
- Route /api/cve/<cve_id> : détail d'une CVE avec lien NVD

Usage :
  cd ~/MCP-RachiDAR
  python3 dashboard/app.py

Accès : http://localhost:5000
"""

import json
import os
import csv
import io
import shutil
import subprocess
import threading
import ipaddress
from pathlib import Path
from collections import Counter
import hmac
import re
from flask import Flask, has_request_context, render_template, jsonify, request, Response, redirect, session
# M10.2 : PLUS d'import de la bibliothèque Docker ici. Le tableau de bord passe
# par un intermédiaire limité (dashboard/intermediaire_docker.py).

# Configuration centralisée, plus de valeurs hardcodées ici
import sys
sys.path.insert(0, str(Path(__file__).parent))
sys.path.insert(0, str(Path(__file__).parent.parent / "analyzer"))
from config import (
    NEO4J_URI, NEO4J_USER, NEO4J_PASSWORD,
    FLASK_HOST, FLASK_PORT, FLASK_DEBUG, FLASK_HOTES, FLASK_TLS_CERT, FLASK_TLS_CLE,
    FICHIER_COMPTES,
    LOG_ALERTES, LOG_GRAPHE, MAPPING_CONTENEURS, MA_POLITIQUE, FICHIER_DECISIONS,
    VERSION, NOM, DESCRIPTION, AUTEUR, INSTITUTION,
    DEPOT_GITHUB, DATE_BUILD, CVE_REFERENCES
)
# Agrégation des alertes (M6.7.2) : couche de présentation, hors détection.
import agregation as ag
# M9.7 : ce que l'analyste voit, ce sont les CONSTATS (un par serveur et
# problème, ou par poste client pour une intention malveillante refusée) ; les
# événements bruts restent consultables (/api/alertes) pour l'enquête.
import constats as cst
from mcp_common import charger_json
import que_faire
import decisions as dcs

import securite as sec                  # M10.2 : authentification, CSRF, Host, en-têtes
import gestion                          # dépôt de capture, politique, comptes, accueil
import intermediaire_docker as inter    # M10.2 : seul accès (limité) à Docker

import journal_securite                 # 2026-12-15 : qui a fait quoi (pentest W7, H1)
import ports_locaux                     # 2026-12-15 : qui écoute la base (pentest W5)

app = Flask(__name__)
sec.installer(app, FLASK_HOTES, tls=bool(FLASK_TLS_CERT and FLASK_TLS_CLE), comptes=lambda: comptes)
comptes = sec.Comptes(FICHIER_COMPTES)
JOURNAL_SECURITE = journal_securite.JournalSecurite(
    os.environ.get("MCP_RACHIDAR_JOURNAL_SECURITE", str(Path(LOG_ALERTES).parent / "securite.jsonl")),
    app.secret_key)


def tracer(evenement, **details):
    """Écrit dans le journal de sécurité, avec l'utilisateur connecté s'il y en a un."""
    JOURNAL_SECURITE.ecrire(evenement, utilisateur=session.get("utilisateur"),
                            role=session.get("role"),
                            adresse=sec.adresse_normalisee(request.remote_addr or "?"), **details)

decisions = dcs.Decisions(FICHIER_DECISIONS)
INONDATION = 20                  # serveurs non déclarés sur UNE machine : anormal en soi

ORDRE_SEVERITE = {"CRITIQUE": 0, "HAUTE": 1, "MOYENNE": 2, "BASSE": 3}


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

from urllib.parse import urlsplit


def _base_joignable(uri, delai=0.5):
    """Vrai si quelque chose écoute à l'adresse de la base (test réseau d'une demi-seconde)."""
    from urllib.parse import urlsplit
    import socket
    try:
        morceaux = urlsplit(uri)
        with socket.create_connection((morceaux.hostname or "localhost", morceaux.port or 7687), timeout=delai):
            return True
    except (OSError, ValueError):
        return False


def neo4j_driver():
    if not NEO4J_PASSWORD:          # M10.3 : aucun mot de passe de repli
        return None
    # La base est FACULTATIVE. Charger la bibliothèque neo4j a pris 27 s sur la machine du
    # laboratoire (mesure -X importtime, 2026-12-15) : on ne la charge que si la base répond,
    # sinon le tableau de bord démarrerait en près d'une minute pour rien.
    if not _base_joignable(NEO4J_URI):
        return None
    # Pentest W5 : un autre compte de la machine pouvait occuper le port de la base
    # arrêtée et recevoir le mot de passe. On n'envoie rien si le port est tenu par un
    # compte autre que root (Docker) ou nous.
    port_base = urlsplit(NEO4J_URI).port or 7687
    if urlsplit(NEO4J_URI).hostname in ("localhost", "127.0.0.1", "::1") and \
            ports_locaux.port_sur(port_base, {0, ports_locaux.moi()}) is False:
        app.logger.error("port %s de la base tenu par un autre compte : connexion refusée", port_base)
        return None
    try:
        from neo4j import GraphDatabase
        d = GraphDatabase.driver(NEO4J_URI, auth=(NEO4J_USER, NEO4J_PASSWORD))
        d.verify_connectivity()
        return d
    except Exception:
        return None


def cible_valide(data):
    """(ip, port) validés, ou None : adresse IP syntaxiquement valide, port entier
    de 1 à 65535 (avant M10.2 : erreur 500 sur un port non numérique)."""
    if not isinstance(data, dict):
        return None
    try:
        ip = str(ipaddress.ip_address(str(data.get("ip", ""))))
        port = int(str(data.get("port", "")))
    except ValueError:
        return None
    return (ip, port) if 1 <= port <= 65535 else None


DOSSIER_LOGS = Path(LOG_ALERTES).parent
DOSSIER_DEMO = DOSSIER_LOGS / "demo"


def vue_demo():
    """Vrai si la personne regarde la démonstration rangée À PART de ses vrais résultats."""
    return bool(has_request_context() and session.get("vue") == "demo"
                and (DOSSIER_DEMO / "mcp-rachidar.log").exists())


def lire_origine():
    """D'où viennent les résultats affichés (rapport humain, H21 et H22)."""
    if vue_demo():
        return {"source": "demonstration", "a_part": True, "fichier": "demo-mcp.pcap"}
    try:
        with open(DOSSIER_LOGS / "origine.json", encoding="utf-8") as f:
            o = json.load(f)
    except (OSError, ValueError):
        o = {}
    if not isinstance(o, dict) or not o:
        return {"source": "inconnue" if LOG_ALERTES.exists() else "aucune"}
    o = {k: o.get(k) for k in ("source", "fichier", "politique", "date", "empreinte_politique", "attentions",
                               "changements")}
    # H4 : du trafic attribué à la sonde active n'est pas analysé. C'est voulu, mais un
    # journal de sonde falsifié en profiterait : le nombre se voit toujours.
    ecartes = [g for g in lire_graphe() if g.get("evenement") == "ECHANGES_ECARTES"]
    nombre = sum(g["nombre"] for g in ecartes if isinstance(g.get("nombre"), int))
    if nombre:
        adresses = sorted({str(a)[:64] for g in ecartes if isinstance(g.get("adresses"), list)
                           for a in g["adresses"]})
        o["attentions"] = (o["attentions"] if isinstance(o["attentions"], list) else []) + [
            f"{nombre} échange(s) non analysé(s), attribué(s) à votre sonde active "
            f"({', '.join(adresses[:5]) or 'adresse inconnue'}). Aucune tournée de la sonde n'était "
            "prévue ? Vérifiez qui peut écrire dans son journal."]
    return o


def lire_alertes():
    if vue_demo():
        return lire_alertes_de(DOSSIER_DEMO / "mcp-rachidar.log")
    return lire_alertes_de(LOG_ALERTES)


def lire_alertes_de(fichier):
    if not fichier.exists():
        return []
    alertes = []
    try:
        with open(fichier, "r", encoding="utf-8") as f:
            for ligne in f:
                ligne = ligne.strip()
                if ligne:
                    a = charger_json(ligne)       # jamais d'exception (imbrication, etc.)
                    if isinstance(a, dict):
                        alertes.append(a)
    except Exception:
        pass
    alertes.sort(key=lambda a: (
        ORDRE_SEVERITE.get(str(a.get("severite", "")), 99),
        str(a.get("timestamp", ""))
    ), reverse=False)
    return alertes


def lire_graphe():
    """Événements de graphe (outils listés / appelés), pour les preuves des constats."""
    fichier = DOSSIER_DEMO / "mcp-graph.log" if vue_demo() else LOG_GRAPHE
    if not fichier.exists():
        return []
    out = []
    try:
        with open(fichier, "r", encoding="utf-8") as f:
            for ligne in f:
                g = charger_json(ligne)
                if isinstance(g, dict):
                    out.append(g)
    except Exception:
        pass
    return out


def lire_constats():
    return dcs.appliquer(cst.construire(lire_alertes(), lire_graphe()), decisions.lire())


# --- Adresses des postes masquées pour un simple lecteur (rapport humain, H15) ---------------
# Un « lecteur » doit voir l'état du réseau, pas qui utilise quoi à quelle heure. L'adresse
# d'un poste devient un pseudonyme STABLE (« poste-3f9a1c ») : on suit un même poste d'un écran
# à l'autre sans savoir lequel. Un analyste, qui doit intervenir, voit la vraie adresse.

_IP = re.compile(r"(?<![0-9A-Za-z.:])(?:\d{1,3}(?:\.\d{1,3}){3}|[0-9A-Fa-f]{0,4}(?::[0-9A-Fa-f]{0,4}){2,7})"
                 r"(?![0-9A-Za-z]|\.\d)")


def pseudonyme(ip):
    return "poste-" + hmac.new(str(app.secret_key).encode(), b"poste|" + str(ip).encode(), "sha256").hexdigest()[:8]


def masquer_postes(obj, serveurs):
    """Remplace toute adresse qui n'est pas celle d'un serveur MCP, dans toute la structure."""
    if isinstance(obj, str):
        def remplacer(m):
            try:
                ipaddress.ip_address(m.group(0))      # « 01:02:03 » (une heure) n'en est pas une
            except ValueError:
                return m.group(0)
            return m.group(0) if m.group(0) in serveurs else pseudonyme(m.group(0))
        return _IP.sub(remplacer, obj)
    if isinstance(obj, list):
        return [masquer_postes(x, serveurs) for x in obj]
    if isinstance(obj, dict):
        return {k: masquer_postes(v, serveurs) for k, v in obj.items()}
    return obj


def selon_role(obj, serveurs=None):
    if sec.ROLES.get(session.get("role"), 0) >= sec.ROLES["analyste"]:
        return obj
    if serveurs is None:
        serveurs = {str(e.get("serveur_ip")) for e in lire_alertes() + lire_graphe() if e.get("serveur_ip")}
    return masquer_postes(obj, serveurs)


# ---------------------------------------------------------------------------
# Routes principales
# ---------------------------------------------------------------------------

@app.route("/connexion", methods=["GET", "POST"])
def connexion():
    """Formulaire de connexion. Protégé par un jeton CSRF propre (session encore
    anonyme), et par le verrouillage après échecs (par compte et par adresse)."""
    erreur, nom = None, ""
    if request.method == "POST":
        jeton = request.form.get("jeton_csrf", "")
        if not sec.jetons_egaux(jeton, session.get("jeton_csrf")):
            erreur = "Formulaire expiré, recommencez."
        else:
            nom = request.form.get("nom", "")[:64]
            role = comptes.verifier(nom, request.form.get("mot_de_passe", ""), request.remote_addr or "?")
            if role:
                sec.ouvrir_session(nom, role, comptes.etat(nom)[1])
                tracer("connexion_reussie")
                return redirect("/")
            attente = comptes.derniere_attente
            JOURNAL_SECURITE.ecrire("connexion_refusee", compte_tente=nom, attente_s=attente,
                                    adresse=sec.adresse_normalisee(request.remote_addr or "?"))
            # Volontairement vague : ne dit pas LEQUEL des deux est faux, ni si le compte existe.
            erreur = (f"Trop d'essais pour ce compte : réessayez dans {attente} seconde(s)."
                      if attente else "Nom d'utilisateur ou mot de passe incorrect.")
    return render_template("connexion.html", jeton_csrf=sec.jeton_avant_connexion(), erreur=erreur,
                           nom=nom), (401 if erreur else 200)


codes_ecran = sec.CodeEcran()


def ecran_disponible():
    """Peut-on montrer une fenêtre à la personne qui fait la demande ? Seulement si l'outil a
    été ouvert depuis le bureau (variable posée par ./mcp-rachidar) et si la demande vient de
    cette machine : un collègue distant ne doit pas ouvrir des fenêtres sur le serveur."""
    return (os.environ.get("MCP_RACHIDAR_BUREAU") == "oui" and bool(shutil.which("zenity"))
            and bool(shutil.which("pkexec"))
            and sec.adresse_normalisee(request.remote_addr or "?") == "locale")


def montrer_code(code):
    noms = ", ".join(sorted(comptes._lire())) or "aucun"
    subprocess.Popen(["zenity", "--info", "--no-wrap", "--no-markup", "--timeout=300",
                      "--title=MCP-RachiDAR",
                      f"--text=Votre code :  {code[:3]} {code[3:]}\n\nNom d'utilisateur :  {noms}\n\n"
                      "Vous n'avez rien demandé ? Fermez cette fenêtre et ne donnez ce code à personne."],
                     stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, start_new_session=True)


def page_oubli(etape, erreur=None, nom=""):
    return render_template("oubli.html", jeton_csrf=sec.jeton_avant_connexion(), etape=etape,
                           erreur=erreur, nom=nom, ecran=ecran_disponible()), (401 if erreur else 200)


@app.route("/mot-de-passe-oublie/code", methods=["POST"])
def code_a_l_ecran():
    """Étape 1 : affiche un code sur l'écran de la machine."""
    if not ecran_disponible():
        return page_oubli("secours")
    if not sec.jetons_egaux(request.form.get("jeton_csrf", ""), session.get("jeton_csrf")):
        return page_oubli("demande", "Page expirée, recommencez.")
    code = codes_ecran.nouveau()
    if code is None:
        return page_oubli("demande", "Un code vient d'être affiché. Attendez 30 secondes avant d'en "
                                     "demander un autre.")
    threading.Thread(target=montrer_apres_verification, args=(code,), daemon=True).start()
    return page_oubli("code")


def montrer_apres_verification(code):
    """Le code ne s'affiche qu'à qui connaît le mot de passe de l'ordinateur."""
    if not sec.identite_confirmee():
        codes_ecran.annuler()
        JOURNAL_SECURITE.ecrire("code_ecran_refuse")
        return
    codes_ecran.activer()
    montrer_code(code)
    JOURNAL_SECURITE.ecrire("code_affiche_a_l_ecran")


@app.route("/mot-de-passe-oublie", methods=["GET", "POST"])
def mot_de_passe_oublie():
    """Étape 2 : le code (écran ou secours) et le nouveau mot de passe."""
    if request.method == "GET":
        return page_oubli("demande" if ecran_disponible() and not request.args.get("secours") else "secours")
    etape = "code" if request.form.get("etape") == "code" and ecran_disponible() else "secours"
    nom, mdp = request.form.get("nom", "")[:64], request.form.get("mot_de_passe", "")
    saisi = request.form.get("code", "")[:64]
    if not sec.jetons_egaux(request.form.get("jeton_csrf", ""), session.get("jeton_csrf")):
        return page_oubli(etape, "Page expirée, recommencez.", nom)
    if mdp != request.form.get("confirmation", ""):
        return page_oubli(etape, "Les deux mots de passe ne sont pas identiques.", nom)
    if len(mdp) < 12:
        return page_oubli(etape, "Le mot de passe doit avoir 12 caractères au moins.", nom)
    attente = 0
    if etape == "code":
        nouveau = None
        if comptes.etat(nom) and codes_ecran.verifier(saisi):
            nouveau = comptes.changer_mot_de_passe(nom, mdp)
    else:
        nouveau = comptes.recuperer(nom, saisi, mdp, request.remote_addr or "?")
        attente = comptes.derniere_attente
    JOURNAL_SECURITE.ecrire("mot_de_passe_recupere" if nouveau else "recuperation_refusee",
                            compte_tente=nom, moyen=etape,
                            adresse=sec.adresse_normalisee(request.remote_addr or "?"))
    if nouveau:
        return render_template("oubli.html", nouveau_code=nouveau)
    return page_oubli(etape, f"Trop d'essais : réessayez dans {attente} seconde(s)." if attente
                      else "Nom d'utilisateur ou code incorrect.", nom)


@app.route("/deconnexion", methods=["POST"])
def deconnexion():
    if "utilisateur" in session:
        tracer("deconnexion")
    sec.fermer_session()
    return redirect("/connexion")


@app.route("/")
def index():
    return render_template("index.html", jeton_csrf=session.get("jeton_csrf", ""),
                           utilisateur=session.get("utilisateur", ""), role=session.get("role", ""))


# ---------------------------------------------------------------------------
# API : santé du système
# ---------------------------------------------------------------------------

@app.route("/api/health")
def api_health():
    """
    Vérifie que tous les composants du système sont opérationnels.
    Utile pour un monitoring automatisé ou un script de démarrage.
    """
    sante = {
        "version": VERSION,
        "neo4j":   False,
        "log_alertes": LOG_ALERTES.exists(),
        "docker":  False
    }
    d = neo4j_driver()
    if d:
        sante["neo4j"] = True
        d.close()
    # Docker vu À TRAVERS l'intermédiaire limité (le tableau de bord n'y accède plus).
    sante["docker"] = bool(inter.demander({"action": "ping"}, delai=2).get("succes"))
    # Docker ne sert qu'à l'action « isoler » : son absence n'est pas une panne. Et sans
    # journal, l'outil n'est pas en panne non plus : aucune analyse n'a encore eu lieu.
    sante["tout_ok"] = sante["neo4j"]
    code = 200 if sante["tout_ok"] else 503
    return jsonify(sante), code


# ---------------------------------------------------------------------------
# API : version et métadonnées
# ---------------------------------------------------------------------------

@app.route("/api/version")
def api_version():
    return jsonify({
        "nom":         NOM,
        "version":     VERSION,
        "description": DESCRIPTION,
        "auteur":      AUTEUR,
        "institution": INSTITUTION,
        "depot":       DEPOT_GITHUB,
        "date_build":  DATE_BUILD,
        "cve_couvertes": list(CVE_REFERENCES.keys())
    })


# ---------------------------------------------------------------------------
# API : statistiques pour l'en-tête
# ---------------------------------------------------------------------------

@app.route("/api/stats")
def api_stats():
    stats = {
        "neo4j_ok": False,
        "serveurs": 0,
        "non_authentifies": 0,
        "non_inventories": 0,
        "alertes_critiques": 0,
        "alertes_hautes": 0
    }
    d = neo4j_driver()
    if d:
        stats["neo4j_ok"] = True
        try:
            with d.session() as s:
                r = s.run("""
                    MATCH (s:MCPServer)
                    RETURN
                        count(s) AS total,
                        count(CASE WHEN s.authentifie = false THEN 1 END) AS non_auth,
                        count(CASE WHEN s.inventorie  = false THEN 1 END) AS non_inv
                """).single()
                if r:
                    stats["serveurs"]         = r["total"]
                    stats["non_authentifies"] = r["non_auth"]
                    stats["non_inventories"]  = r["non_inv"]
        except Exception:
            pass
        finally:
            d.close()
    # M9.7 : comptes sur les CONSTATS et alertes client, pas sur les événements
    # bruts (un parcours OAuth normal ne compte plus comme une alerte).
    tous = [c for c in lire_constats() if c["categorie"] != "inventaire"]
    vus = [c for c in tous if not c["ecarte"]]
    stats["acceptes"] = len(tous) - len(vus)
    stats["alertes_critiques"] = sum(1 for c in vus if c["severite"] == "CRITIQUE")
    stats["alertes_hautes"] = sum(1 for c in vus if c["severite"] == "HAUTE")
    stats["constats"] = sum(1 for c in vus if c["categorie"] == "constat")
    stats["alertes_client"] = sum(1 for c in vus if c["categorie"] == "alerte_client")
    return jsonify(stats)


# ---------------------------------------------------------------------------
# API : inventaire
# ---------------------------------------------------------------------------

def duree_secondes(debut, fin):
    """Écart en secondes entre deux dates ISO 8601, ou None si inconnu."""
    from datetime import datetime
    try:
        return (datetime.fromisoformat(fin) - datetime.fromisoformat(debut)).total_seconds()
    except (TypeError, ValueError):
        return None


@app.route("/api/inventaire")
def api_inventaire():
    d = neo4j_driver()
    if not d:
        return jsonify({"erreur": ("La base Neo4j n'est pas démarrée. L'onglet Constats fonctionne "
                                   "sans elle. Pour l'inventaire : ./mcp-rachidar base demarrer"),
                        "serveurs": []})
    try:
        with d.session() as s:
            result = s.run("""
                MATCH (h:Host)-[:EXPOSES]->(srv:MCPServer)
                OPTIONAL MATCH (t:Tool)-[:RUNS_ON]->(srv)
                OPTIONAL MATCH (ag:Agent)-[:INVOKES]->(t)
                OPTIONAL MATCH (srv)-[:A_ALERTE]->(al:Alerte)
                RETURN
                    h.ip                          AS host_ip,
                    srv.ip                        AS ip,
                    srv.port                      AS port,
                    srv.authentifie               AS authentifie,
                    srv.inventorie                AS inventorie,
                    srv.vulnerable_dns_rebinding  AS vuln_dns,
                    srv.outils_exposes_sans_auth  AS outils_exposes,
                    srv.vulnerabilites            AS cves,
                    srv.statut                    AS statut,
                    srv.premiere_observation      AS premiere_obs,
                    srv.derniere_observation      AS derniere_obs,
                    srv.nb_observations           AS nb_obs,
                    srv.declare                   AS declare,
                    srv.versions_protocole        AS versions,
                    srv.desync_acceptee           AS desync,
                    collect(DISTINCT t.nom)       AS outils,
                    collect(DISTINCT ag.agent_id) AS agents,
                    count(DISTINCT al)            AS nb_alertes
            """)
            serveurs = []
            for r in result:
                ip, port = r["ip"], r["port"]
                serveurs.append({
                    "host_ip":        r["host_ip"],
                    "ip":             ip,
                    "port":           port,
                    "authentifie":    r["authentifie"],
                    "inventorie":     r["inventorie"],
                    "vuln_dns":       r["vuln_dns"],
                    "outils_exposes": r["outils_exposes"],
                    "cves":           r["cves"] or [],
                    "statut":         r["statut"] or "actif",
                    "outils":         [o for o in r["outils"] if o],
                    "agents":         [a for a in r["agents"] if a],
                    "nb_alertes":     r["nb_alertes"],
                    # Éphémérité : la durée de vie observée (dernière moins
                    # première observation) aide à repérer les serveurs qui
                    # apparaissent puis disparaissent (MCP09 Shadow MCP).
                    "premiere_obs":   r["premiere_obs"],
                    "derniere_obs":   r["derniere_obs"],
                    "duree_vie_s":    duree_secondes(r["premiere_obs"], r["derniere_obs"]),
                    "nb_obs":         r["nb_obs"] or 0,
                    "declare":        r["declare"],
                    "versions":       r["versions"] or [],
                    "desync":         bool(r["desync"]),
                    "conteneur":      MAPPING_CONTENEURS.get((ip, port))
                })
        return jsonify({"serveurs": selon_role(serveurs, {x for s in serveurs for x in (s["ip"], s["host_ip"])})})
    except Exception as e:
        app.logger.error("inventaire : %s", type(e).__name__)   # M10.2 : pas de détail au client
        return jsonify({"erreur": "erreur de lecture", "serveurs": []}), 500
    finally:
        d.close()


# ---------------------------------------------------------------------------
# API : alertes
# ---------------------------------------------------------------------------

@app.route("/api/alertes")
def api_alertes():
    filtre = request.args.get("severite", "").upper()
    alertes = lire_alertes()
    if filtre:
        alertes = [a for a in alertes if a.get("severite") == filtre]
    return jsonify({"alertes": selon_role(alertes[:200]), "total": len(alertes)})


@app.route("/api/constats")
def api_constats():
    """M9.7 : CONSTATS (faiblesse confirmée d'un serveur), ALERTES CLIENT
    (intention malveillante refusée, rattachée au poste) et, sur demande
    (?inventaire=1), l'inventaire (INFO, aucune alerte). Filtre ?severite=."""
    filtre = request.args.get("severite", "").upper()
    voir_inv = request.args.get("inventaire") == "1"
    res = [c for c in lire_constats() if voir_inv or c["categorie"] != "inventaire"]
    # H13 : une inondation de faux serveurs sur une machine doit devenir UN fait très visible,
    # au lieu de pousser les autres constats hors de l'écran.
    par_machine = Counter(str(c["cible"]).rsplit(":", 1)[0] for c in res if c["probleme"] == "SERVEUR_NON_DECLARE")
    inondations = [{"machine": m, "serveurs": n} for m, n in par_machine.most_common(5) if n >= INONDATION]
    acceptes = sum(1 for c in res if c["ecarte"])
    if filtre == "ACCEPTES":
        res = [c for c in res if c["ecarte"]]
    else:
        res = [c for c in res if not c["ecarte"] and (not filtre or c["severite"] == filtre)]
    total = len(res)
    res = res[:5000 if request.args.get("tout") == "1" else 200]
    for c in res:
        c.pop("preuves", None)   # échantillon brut : sur /api/alertes
        c["aide"] = que_faire.aide(c["probleme"], c["rattachement"])
    return jsonify({"constats": selon_role(res), "total": total, "acceptes": acceptes,
                    "inondations": inondations, "evenements_bruts": len(lire_alertes())})


@app.route("/api/origine")
def api_origine():
    return jsonify(selon_role(lire_origine()))


@app.route("/api/confirmer", methods=["POST"])
def api_confirmer():
    """Mot de passe retapé avant une action grave ; essais ralentis comme à la connexion."""
    corps = request.get_json(silent=True)
    mdp = corps.get("mot_de_passe") if isinstance(corps, dict) else None
    nom = session["utilisateur"]
    if isinstance(mdp, str) and comptes.verifier(nom, mdp, request.remote_addr or "?"):
        sec.confirmer_session()
        return jsonify({"succes": True})
    tracer("confirmation_refusee")
    attente = comptes.derniere_attente
    return jsonify({"succes": False, "message": f"Trop d'essais : réessayez dans {attente} seconde(s)."
                    if attente else "Mot de passe incorrect."}), 403


# --- Décisions : « c'est normal chez nous », « c'est réglé » (rapport humain, H25) -------------

@app.route("/api/decisions")
def api_decisions():
    liste = [d for d in decisions.lire() if d.get("etat") in ("active", "proposee")]
    liste.sort(key=lambda d: (d.get("etat") != "proposee", str(d.get("expire") or "9")))
    return jsonify({"decisions": selon_role(liste), "motifs": list(dcs.MOTIFS.items()), "seul": len(comptes._lire()) < 2})


@app.route("/api/decisions", methods=["POST"])
@sec.exiger_role("analyste")
def api_decider():
    corps = request.get_json(silent=True)
    corps = corps if isinstance(corps, dict) else {}
    constat = next((c for c in lire_constats() if c["id"] == corps.get("constat")), None)
    if vue_demo():
        return jsonify({"succes": False, "message": "Ceci est la démonstration : rien à décider ici."}), 400
    if constat is None:
        return jsonify({"succes": False, "message": "Ce point n'est plus dans les résultats."}), 404
    try:
        d = decisions.ajouter(constat, corps.get("genre"), session["utilisateur"], corps.get("motif"),
                              corps.get("commentaire"), corps.get("responsable"), corps.get("jours"),
                              seul=len(comptes._lire()) < 2)
    except dcs.DecisionRefusee as e:
        return jsonify({"succes": False, "message": str(e)}), 400
    tracer("decision", genre=d["genre"], probleme=d["probleme"], cible=d["cible"], severite=d["severite"],
           motif=d["motif"], commentaire=d["commentaire"], responsable=d["responsable"], expire=d["expire"],
           etat=d["etat"])
    return jsonify({"succes": True, "etat": d["etat"], "message": (
        "Proposé. Un autre administrateur doit valider : le point reste affiché d'ici là." if d["etat"] == "proposee"
        else "C'est noté. Le point reviendra si quelque chose change.")})


@app.route("/api/decisions/<action>", methods=["POST"])
@sec.exiger_role("analyste")
def api_decision_suite(action):
    corps = request.get_json(silent=True)
    ident = corps.get("id") if isinstance(corps, dict) else None
    if action == "valider" and sec.ROLES.get(session.get("role"), 0) < sec.ROLES["administrateur"]:
        return jsonify({"succes": False, "message": "Seul un administrateur peut valider."}), 403
    if action not in ("valider", "annuler"):
        return jsonify({"succes": False, "message": "action inconnue"}), 404
    try:
        d = getattr(decisions, action)(ident, session["utilisateur"])
    except dcs.DecisionRefusee as e:
        return jsonify({"succes": False, "message": str(e)}), 400
    tracer(f"decision_{action}", probleme=d["probleme"], cible=d["cible"], auteur_initial=d["auteur"])
    return jsonify({"succes": True, "message": "Validé." if action == "valider" else "Annulé : le point revient."})


@app.route("/api/alertes_agregees")
def api_alertes_agregees():
    """Alertes AGRÉGÉES par (serveur, type, fenêtre de temps) : une entrée avec
    compteur, première et dernière occurrence. Le détail par requête reste sur
    /api/alertes. Fenêtre configurable (secondes) via ?fenetre=N (défaut 60).
    Sur du volume, cela réduit fortement le nombre de lignes à lire (M6.7.2)."""
    try:
        # Borne : 1 s à 30 jours (audit, constat 15 : fenetre=0 donnait une erreur 500).
        fenetre = min(max(int(request.args.get("fenetre", ag.FENETRE_DEFAUT)), 1), 30 * 86400)
    except ValueError:
        fenetre = ag.FENETRE_DEFAUT
    brutes = lire_alertes()
    # M9.7 : l'agrégation présente des CONSTATS par fenêtre de temps (plus des
    # événements bruts) ; le détail par requête reste sur /api/alertes.
    vue = ag.agreger_constats(brutes, lire_graphe(), fenetre_s=fenetre)
    return jsonify({"fenetre_s": fenetre, "alertes_brutes": len(brutes),
                    "groupes": len(vue), "constats": selon_role(vue[:200])})


# ---------------------------------------------------------------------------
# API : export CSV des alertes
# ---------------------------------------------------------------------------

def _cellule_sure(v):
    """Neutralise une cellule qu'un tableur prendrait pour une formule.

    Pentest W15 : un tableur ignore les espaces (même insécables) et lit « ＝ » pleine
    chasse comme « = ». On normalise donc (NFKC) et on regarde le premier caractère
    visible ; ces textes viennent du trafic réseau, donc d'un attaquant possible."""
    import unicodedata
    if not isinstance(v, str) or not v:
        return v
    visible = unicodedata.normalize("NFKC", v).lstrip(" \t\r\n\u00a0\u200b\ufeff")
    if visible[:1] in ("=", "+", "-", "@", "|", "%") or v[:1] in ("\t", "\r", "\n"):
        return "'" + v
    return v


@app.route("/api/export/alertes.csv")
@sec.exiger_role("analyste")
@sec.exiger_confirmation
def export_alertes_csv():
    """
    Exporte toutes les alertes au format CSV.
    Permet à un analyste de partager les résultats, d'alimenter un rapport
    ou d'importer dans un tableur. Indispensable pour la reproductibilité.
    """
    motif = request.args.get("motif", "").strip()[:200]
    if len(motif) < 5:
        return jsonify({"succes": False, "message": "Indiquez pourquoi vous exportez ces données."}), 400
    alertes = lire_alertes()
    sortie = io.StringIO()
    champs = [
        "timestamp", "type", "cve", "severite", "resultat", "code_http",
        "serveur_ip", "serveur_port", "client_ip", "client_port",
        "methode", "detail"
    ]
    writer = csv.DictWriter(sortie, fieldnames=champs, extrasaction="ignore")
    writer.writeheader()
    # Une cellule qui commence par = + - @ serait EXÉCUTÉE comme une formule par un
    # tableur, et ces textes viennent du trafic : on les neutralise par une apostrophe.
    writer.writerows({k: _cellule_sure(v) for k, v in a.items()} for a in alertes)
    # Pentest H15 : l'export contient les adresses des postes ; il est réservé aux
    # analystes et chaque export est tracé (qui, quand, combien de lignes).
    tracer("export_csv", lignes=len(alertes), motif=motif)
    return Response(
        sortie.getvalue(),
        mimetype="text/csv",
        headers={
            "Content-Disposition":
                f"attachment; filename=mcp-rachidar-alertes.csv"
        }
    )


# ---------------------------------------------------------------------------
# API : détail d'une CVE
# ---------------------------------------------------------------------------

@app.route("/api/cve/<cve_id>")
def api_cve(cve_id):
    cve = CVE_REFERENCES.get(cve_id.upper())
    if not cve:
        return jsonify({"erreur": f"CVE {cve_id} non référencée dans MCP-RachiDAR"}), 404
    return jsonify({"cve_id": cve_id.upper(), **cve})


# ---------------------------------------------------------------------------
# API : graphe (format vis.js)
# ---------------------------------------------------------------------------

@app.route("/api/graphe")
def api_graphe():
    d = neo4j_driver()
    if not d:
        return jsonify({"nodes": [], "edges": []})
    try:
        with d.session() as s:
            result = s.run("""
                MATCH (h:Host)-[:EXPOSES]->(srv:MCPServer)
                OPTIONAL MATCH (t:Tool)-[:RUNS_ON]->(srv)
                OPTIONAL MATCH (ag:Agent)-[:INVOKES]->(t)
                RETURN h, srv, t, ag
            """)
            nodes, edges, edge_ids = {}, [], set()

            for r in result:
                h, srv = r["h"], r["srv"]
                hid = f"Host_{h['ip']}"
                if hid not in nodes:
                    nodes[hid] = {
                        "id": hid, "label": h["ip"],
                        "group": "Host",
                        "title": f"Machine hôte : {h['ip']}"
                    }
                sid = f"MCP_{srv['ip']}_{srv['port']}"
                if sid not in nodes:
                    auth = srv.get("authentifie")
                    cves = ", ".join(srv.get("vulnerabilites") or []) or "Aucune"
                    nodes[sid] = {
                        "id": sid,
                        "label": f"{srv['ip']}:{srv['port']}",
                        "group": "MCPServer_vuln" if auth is False else "MCPServer_ok",
                        "title": (
                            f"Serveur MCP\nAuth : {'OUI' if auth else 'inconnue' if auth is None else 'NON ⚠️'}\n"
                            f"Statut : {srv.get('statut','actif')}\nCVE : {cves}"
                        )
                    }
                eid = f"e_{hid}_{sid}"
                if eid not in edge_ids:
                    edges.append({"from": hid, "to": sid,
                                  "label": "EXPOSES", "arrows": "to"})
                    edge_ids.add(eid)

                t = r["t"]
                if t:
                    tid = f"Tool_{t['nom']}_{srv['ip']}_{srv['port']}"
                    if tid not in nodes:
                        nodes[tid] = {
                            "id": tid, "label": t["nom"],
                            "group": "Tool",
                            "title": f"Outil : {t['nom']}\n{t.get('description','')}"
                        }
                    eid2 = f"e_{tid}_{sid}"
                    if eid2 not in edge_ids:
                        edges.append({"from": tid, "to": sid,
                                      "label": "RUNS_ON", "arrows": "to"})
                        edge_ids.add(eid2)

                    ag = r["ag"]
                    if ag:
                        aid = f"Agent_{ag['agent_id']}"
                        if aid not in nodes:
                            nodes[aid] = {
                                "id": aid,
                                "label": ag.get("nom", ag["agent_id"]),
                                "group": "Agent",
                                "title": (
                                    f"Agent IA : {ag.get('nom','?')}\n"
                                    f"Version : {ag.get('version','?')}"
                                )
                            }
                        eid3 = f"e_{aid}_{tid}"
                        if eid3 not in edge_ids:
                            edges.append({"from": aid, "to": tid,
                                          "label": "INVOKES", "arrows": "to"})
                            edge_ids.add(eid3)

        serveurs = {str(n["id"]).split("_")[1] for n in nodes.values() if n["group"] != "Agent"
                    and not str(n["id"]).startswith("Tool_")}
        return jsonify(selon_role({"nodes": list(nodes.values()), "edges": edges}, serveurs))
    except Exception as e:
        app.logger.error("graphe : %s", type(e).__name__)       # M10.2 : pas de détail au client
        return jsonify({"erreur": "erreur de lecture", "nodes": [], "edges": []}), 500
    finally:
        d.close()


# ---------------------------------------------------------------------------
# API SOAR
# ---------------------------------------------------------------------------

@app.route("/api/soar/surveiller", methods=["POST"])
@sec.exiger_role("analyste")
def soar_surveiller():
    return _marquer("SET srv.surveillance_renforcee = true, srv.statut = 'surveille'",
                    "ajouté à la surveillance renforcée")


@app.route("/api/soar/inventorier", methods=["POST"])
@sec.exiger_role("analyste")
def soar_inventorier():
    # H6 : « inventorié » veut dire « vu par l'équipe », pas « autorisé ». Seule la politique
    # autorise. La marque s'enlève aussi.
    corps = request.get_json(silent=True)
    if isinstance(corps, dict) and corps.get("annuler") is True:
        return _marquer("SET srv.inventorie = false", "remis parmi les serveurs à examiner")
    return _marquer("SET srv.inventorie = true", "marqué comme vu par l'équipe (il reste à déclarer "
                    "dans la politique s'il est légitime)")


def _marquer(affectation, texte):
    """Marque un serveur dans Neo4j. M10.2 : entrée validée (400), requête
    paramétrée, message d'erreur générique (avant : texte brut de l'exception)."""
    cible = cible_valide(request.get_json(silent=True))
    if not cible:
        return jsonify({"succes": False, "message": "adresse ou port invalide"}), 400
    ip, port = cible
    d = neo4j_driver()
    if not d:
        return jsonify({"succes": False, "message": "Neo4j indisponible."}), 503
    try:
        with d.session() as s:
            # affectation : texte FIXE choisi par le code, jamais par la requête.
            s.run("MATCH (srv:MCPServer {ip: $ip, port: $port}) " + affectation, ip=ip, port=port)
        tracer("action_soar", action=request.path.rsplit("/", 1)[-1], cible=f"{ip}:{port}")
        return jsonify({"succes": True, "message": f"Serveur {ip}:{port} {texte}."})
    except Exception as e:                       # noqa: BLE001
        app.logger.error("SOAR : %s", type(e).__name__)
        return jsonify({"succes": False, "message": "échec de l'action"}), 500
    finally:
        d.close()


@app.route("/api/soar/isoler", methods=["POST"])
@sec.exiger_role("administrateur")
@sec.exiger_confirmation
def soar_isoler():
    corps = request.get_json(silent=True)
    cible = cible_valide(corps)
    if not cible:
        return jsonify({"succes": False, "message": "adresse ou port invalide"}), 400
    motif = str(corps.get("motif") or "").strip()[:200]
    if len(motif) < 5:               # H19 : couper un service se justifie par écrit
        return jsonify({"succes": False, "message": "Indiquez pourquoi vous isolez ce serveur."}), 400
    ip, port = cible
    conteneur = MAPPING_CONTENEURS.get((ip, port))
    if not conteneur:
        return jsonify({"succes": False, "message": (
            f"Aucun conteneur connu pour {ip}:{port}. Action manuelle requise sur le pare-feu réseau.")})
    # M10.2 : demande à l'intermédiaire LIMITÉ (seul à parler au démon Docker,
    # seulement pour arrêter un conteneur de la liste autorisée).
    r = inter.demander({"action": "arreter", "conteneur": conteneur})
    tracer("action_soar", action="isoler", cible=f"{ip}:{port}", conteneur=conteneur, motif=motif,
           resultat="succes" if r.get("succes") else "echec")
    if r.get("succes"):
        d = neo4j_driver()
        if d:
            try:
                with d.session() as s:
                    s.run("MATCH (srv:MCPServer {ip: $ip, port: $port}) SET srv.statut = 'isole'",
                          ip=ip, port=port)
            finally:
                d.close()
        return jsonify({"succes": True, "message": f"Conteneur '{conteneur}' arrêté. Serveur {ip}:{port} isolé."})
    return jsonify({"succes": False, "message": r.get("message", "échec de l'isolement")})


# ---------------------------------------------------------------------------
# Tout par clic : captures déposées, politique, comptes, premier lancement
# ---------------------------------------------------------------------------

gestion.installer(app, Path(__file__).resolve().parent.parent, DOSSIER_LOGS, MA_POLITIQUE,
                  comptes=lambda: comptes, tracer=tracer, origine=lire_origine,
                  ecran=ecran_disponible)


# ---------------------------------------------------------------------------
# Point d'entrée
# ---------------------------------------------------------------------------

if __name__ == "__main__":
    print(f"[{NOM} v{VERSION}] Dashboard SOAR, http://{FLASK_HOST}:{FLASK_PORT}")
    print(f"[{NOM}] Neo4j  : {NEO4J_URI}")
    print(f"[{NOM}] Log    : {LOG_ALERTES}")
    # M10.2 : TLS si un certificat est configuré (FLASK_TLS_CERT, FLASK_TLS_CLE).
    # Pentest W9 : la console de débogage exécute du code ; on ne l'ouvre JAMAIS sur une
    # simple variable FLASK_DEBUG oubliée dans .env, seulement en développement déclaré.
    debogage = FLASK_DEBUG and os.environ.get("MCP_RACHIDAR_DEVELOPPEMENT") == "oui"
    if FLASK_DEBUG and not debogage:
        print(f"[{NOM}] FLASK_DEBUG ignoré (mode débogage dangereux ; voir docs/GUIDE_UTILISATEUR.md).")
    if debogage:
        app.run(host=FLASK_HOST, port=FLASK_PORT, debug=True)
    else:
        import serveur                    # délais et plafond de connexions (pentest W10)
        serveur.servir(app, FLASK_HOST, FLASK_PORT, FLASK_TLS_CERT, FLASK_TLS_CLE)
