"""
MCP-RachiDAR : tout ce qui se faisait en ligne de commande, par clic (2026-12-16).

Demande d'AGRO : « l'humain a la flemme de taper des commandes ». Ce module ajoute au tableau
de bord : l'analyse d'une capture déposée dans la page, la démonstration, la politique et les
réglages en formulaire, les comptes, et le premier lancement.

Règles de sécurité communes :
  - chaque action a un rôle minimal, vérifié ICI et non dans la page ;
  - ce qui change la sécurité (politique, comptes) redemande le mot de passe ;
  - tout est noté dans le journal scellé ;
  - un fichier déposé n'est JAMAIS ouvert par le tableau de bord lui-même : un programme
    séparé, à la mémoire et à la durée limitées, l'analyse. S'il tombe, l'interface reste.
"""

import ipaddress
import json
import os
import re
import secrets
import shutil
import subprocess
import sys
import threading
import time
from datetime import datetime
from pathlib import Path

import yaml
from flask import Request, jsonify, redirect, render_template, request, session

import securite as sec
import suivi_politique
import surveillance
import verifier_politique
from mcp_common import FREQUENCE_FENETRE_DEFAUT, FREQUENCE_SEUIL_DEFAUT
from politique import charger_yaml

DEPOT_MAX = 500 * 1024 * 1024          # capture déposée : 500 Mo au plus
ANALYSE_DUREE_MAX = 60 * 60            # secondes
ANALYSE_MEMOIRE_MAX = 2 * 1024 ** 3    # octets : la machine visée a 8 Go
# Premiers octets d'une capture : pcap (deux ordres d'octets, micro et nanosecondes), pcapng.
MAGIES = (b"\xd4\xc3\xb2\xa1", b"\xa1\xb2\xc3\xd4", b"\x4d\x3c\xb2\xa1", b"\xa1\xb2\x3c\x4d", b"\x0a\x0d\x0d\x0a")
NOM_COMPTE = re.compile(r"[A-Za-z0-9_.-]{1,32}")
EN_TETE_POLITIQUE = """\
# =============================================================================
# MCP-RachiDAR : MA POLITIQUE (ce qui est NORMAL chez vous)
# Ce fichier est écrit par le tableau de bord, page « Ce qui est autorisé ».
# Vous pouvez aussi le modifier à la main ; vos commentaires ne seront pas gardés
# au prochain enregistrement par la page. Anciennes versions : policy/historique/
# =============================================================================
"""

# Réglages proposés dans la page : (clé, sous-clé, type, valeur conseillée, titre, explication).
REGLAGES = [
    ("versions_protocole_autorisees", None, "liste", ["2026-07-28", "2025-11-25"],
     "Versions du protocole MCP acceptées",
     "Un serveur qui en utilise une autre est signalé. Les anciennes versions ont moins de protections."),
    ("domaines_internes", None, "liste", [],
     "Vos noms de domaine internes",
     "Exemple : .mon-entreprise.local. Sans eux, l'outil peut prendre un de vos noms pour un piège."),
    ("frequence", "seuil_appels", "nombre", FREQUENCE_SEUIL_DEFAUT,
     "Rafale : nombre d'appels qui déclenche l'alerte",
     "Plus petit : plus d'alertes. Plus grand : une aspiration de données passe plus facilement."),
    ("frequence", "fenetre_secondes", "nombre", int(FREQUENCE_FENETRE_DEFAUT),
     "Rafale : durée observée (secondes)", "Le nombre ci-dessus est compté sur cette durée."),
    ("delais", "cloture_constat_secondes", "nombre", 86400,
     "Fermer un point après ce temps sans nouvelle preuve (secondes)",
     "86400 secondes font un jour. Ne concerne que l'envoi vers un SIEM."),
    ("conservation", "archives_jours", "nombre", 90,
     "Garder les anciens résultats (jours)",
     "Les résultats contiennent des adresses de postes, donc des données personnelles : ne les "
     "gardez pas plus longtemps que nécessaire. L'effacement est proposé, jamais automatique."),
]


class RequeteLimitee(Request):
    """Taille maximale d'une requête : 64 Ko partout, sauf pour le dépôt d'une capture."""

    @property
    def max_content_length(self):
        return DEPOT_MAX if self.path == "/api/analyse" else 64 * 1024

    @max_content_length.setter
    def max_content_length(self, _v):
        pass


class Travail:
    """UNE analyse à la fois, dans un programme séparé."""

    def __init__(self):
        self._verrou = threading.Lock()
        self._etat = {"en_cours": False, "nom": None, "fini": None, "succes": None, "message": ""}

    def etat(self):
        with self._verrou:
            return dict(self._etat)

    def reserver(self, nom):
        with self._verrou:
            if self._etat["en_cours"]:
                return False
            self._etat = {"en_cours": True, "nom": nom, "fini": None, "succes": None, "message": ""}
            return True

    def liberer(self, succes, message):
        with self._verrou:
            self._etat.update(en_cours=False, succes=succes, message=message,
                              fini=datetime.now().astimezone().isoformat(timespec="seconds"))

    def lancer(self, commande, racine, a_effacer=None):
        threading.Thread(target=self._executer, args=(commande, racine, a_effacer), daemon=True).start()

    def _executer(self, commande, racine, a_effacer):
        succes, message = False, "L'analyse s'est arrêtée. Le fichier est peut-être abîmé."
        try:
            r = subprocess.run(commande, cwd=racine, capture_output=True, text=True, errors="replace",
                               stdin=subprocess.DEVNULL, timeout=ANALYSE_DUREE_MAX, preexec_fn=_brider)
            erreurs = [x for x in r.stdout.splitlines() if x.startswith("[ERREUR]")]
            succes = r.returncode == 0
            message = "Analyse terminée." if succes else (erreurs[0][9:] if erreurs else message)
        except subprocess.TimeoutExpired:
            message = "L'analyse a dépassé une heure : elle a été arrêtée. Découpez la capture."
        except OSError:
            message = "L'analyse n'a pas pu démarrer. Lancez le diagnostic (page Réglages)."
        finally:
            if a_effacer:                  # notre COPIE ; l'original est resté chez la personne
                try:
                    os.remove(a_effacer)
                except OSError:
                    pass
            self.liberer(succes, message)


def _brider():
    """Dans le programme d'analyse : mémoire bornée, priorité basse (le PC reste utilisable)."""
    import resource
    resource.setrlimit(resource.RLIMIT_AS, (ANALYSE_MEMOIRE_MAX, ANALYSE_MEMOIRE_MAX))
    os.nice(10)


def nom_affichable(nom):
    """Nom de fichier venu du navigateur : sans dossier, sans caractère de contrôle, borné."""
    nom = os.path.basename(str(nom or "").replace("\\", "/"))
    return re.sub(r"[^\w. ()+-]", "_", nom)[:80].lstrip(".-") or "capture.pcap"


def _liste(v, maximum=200):
    """Texte (une ligne ou une virgule par élément) ou liste -> liste de textes bornés."""
    if isinstance(v, str):
        v = re.split(r"[\n,;]+", v)
    return [str(x).strip()[:200] for x in (v if isinstance(v, list) else []) if str(x).strip()][:maximum]


def serveur_depuis(corps):
    """Entrée de politique à partir du formulaire. ValueError (texte affichable) si invalide."""
    s = {"nom": str(corps.get("nom") or "").strip()[:80]}
    if not s["nom"]:
        raise ValueError("Donnez un nom à ce serveur : il apparaîtra dans les résultats.")
    ip = str(corps.get("ip") or "").strip()
    if ip:
        try:
            s["ip"] = str(ipaddress.ip_address(ip))
        except ValueError:
            raise ValueError(f"« {ip[:60]} » n'est pas une adresse IP (exemple : 10.0.0.15).") from None
    port = str(corps.get("port") or "").strip()
    if port:
        if not port.isdigit() or not 1 <= int(port) <= 65535:
            raise ValueError("Le port est un nombre entre 1 et 65535.")
        s["port"] = int(port)
    noms = _liste(corps.get("noms_dns"))
    if noms:
        s["noms_dns"] = noms
    if not ip and not noms:
        raise ValueError("Indiquez l'adresse IP du serveur (ou, si elle change, son nom DNS).")
    s["responsable"] = str(corps.get("responsable") or "").strip()[:80]
    if not s["responsable"]:
        raise ValueError("Indiquez un responsable : la personne à prévenir en cas de problème.")
    s["outils_autorises"] = _liste(corps.get("outils_autorises"))
    sorties = []
    for x in _liste(corps.get("sorties_autorisees")):
        hote, _, p = x.rpartition(":")
        try:
            sorties.append({"ip": str(ipaddress.ip_address(hote.strip("[]"))), "port": int(p)})
        except ValueError:
            raise ValueError(f"La destination « {x[:60]} » s'écrit adresse:port (exemple : 10.0.0.20:443).") from None
    if sorties:
        s["sorties_autorisees"] = sorties
    return s


def installer(app, racine, dossier_logs, fichier_politique, comptes, tracer, origine, ecran=lambda: False):
    """Branche les routes. comptes et origine : fonctions (les tests remplacent les objets)."""
    racine = Path(racine)
    # Lus à CHAQUE requête : les tests les remplacent par des dossiers jetables.
    lieux = app.extensions["lieux"] = {"logs": Path(dossier_logs), "politique": Path(fichier_politique)}
    app.request_class = RequeteLimitee
    travail = app.extensions["travail_analyse"] = Travail()
    cle_accueil = {"cle": os.environ.pop("MCP_RACHIDAR_CLE_ACCUEIL", None), "fin": time.monotonic() + 15 * 60}
    app.extensions["cle_accueil"] = cle_accueil

    def refus(texte, code=400, **plus):
        return jsonify({"succes": False, "message": texte, **plus}), code

    def corps_json():
        c = request.get_json(silent=True)
        return c if isinstance(c, dict) else {}

    # --- Analyse d'une capture déposée, et démonstration ------------------------------------

    @app.route("/api/analyse", methods=["GET"])
    def etat_analyse():
        return jsonify(travail.etat())

    @app.route("/api/analyse", methods=["POST"])
    @sec.exiger_role("analyste")
    def deposer_capture():
        nom = nom_affichable(request.args.get("nom"))
        if surveillance.etat(lieux["logs"])["active"]:
            return refus("Une surveillance en direct est en cours : ses résultats et ceux du fichier se "
                         "mélangeraient. Arrêtez-la d'abord.", 409)
        if not travail.reserver(nom):
            return refus("Une analyse est déjà en cours. Attendez qu'elle finisse.", 409)
        dossier = lieux["logs"] / "depots"
        chemin = dossier / f"{secrets.token_hex(8)}.pcap"
        try:
            os.makedirs(dossier, mode=0o700, exist_ok=True)
            libre = os.statvfs(dossier)
            annonce = request.content_length or 0
            if libre.f_bavail * libre.f_frsize < annonce + 10 ** 9:
                raise ValueError("Il ne reste pas assez de place sur le disque pour cette capture.")
            recu = 0
            with os.fdopen(os.open(chemin, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "wb") as f:
                while True:
                    bloc = request.stream.read(1 << 20)
                    if not bloc:
                        break
                    if recu == 0 and not bloc.startswith(MAGIES):
                        raise ValueError("Ce fichier n'est pas une capture réseau (.pcap ou .pcapng).")
                    recu += len(bloc)
                    if recu > DEPOT_MAX:
                        raise ValueError("Capture trop grosse : 500 Mo au plus.")
                    f.write(bloc)
            if recu == 0:
                raise ValueError("Le fichier est vide.")
            if annonce and recu != annonce:
                raise ValueError("Le fichier n'est pas arrivé en entier. Recommencez.")
        except Exception as e:                          # noqa: BLE001 (toujours libérer la place)
            try:
                os.remove(chemin)
            except OSError:
                pass
            texte = str(e) if isinstance(e, ValueError) else "Le fichier n'a pas pu être reçu (500 Mo au plus)."
            travail.liberer(False, texte)
            return refus(texte)
        tracer("capture_deposee", fichier=nom, octets=recu)
        session.pop("vue", None)
        travail.lancer([sys.executable, str(racine / "mcp-rachidar"), "analyser", str(chemin), "--nom", nom],
                       str(racine), a_effacer=str(chemin))
        return jsonify({"succes": True, "message": "Analyse commencée."})

    # --- Surveillance en direct ---------------------------------------------------------------
    # Le tableau de bord ne capture rien et n'a aucun droit particulier. Il lance la commande
    # « surveiller », qui fait demander le mot de passe par une fenêtre du SYSTÈME (pkexec) :
    # l'outil ne le voit jamais, et seul tcpdump reçoit des droits, rendus aussitôt.

    def empechement():
        if not ecran():
            return ("La surveillance se lance depuis l'ordinateur où l'outil est installé, en l'ouvrant par "
                    "son icône. Sur un serveur sans écran : ./mcp-rachidar surveiller, dans un terminal.")
        for outil, paquet in (("tcpdump", "tcpdump"), ("pkexec", "polkitd")):
            if not shutil.which(outil):
                return f"Il manque le programme « {outil} ». À installer : sudo apt install {paquet}"
        return None

    def accords():
        try:
            with open(lieux["logs"] / "accord_surveillance.json", encoding="utf-8") as f:
                d = json.load(f)
            return sorted(d) if isinstance(d, dict) else []
        except (OSError, ValueError):
            return []

    def derniere_erreur():
        try:
            with open(lieux["logs"] / "surveillance.log", encoding="utf-8", errors="replace") as f:
                lignes = [x.split("ERREUR", 1)[1] for x in f.read()[-20000:].splitlines() if "ERREUR" in x]
            return lignes[-1].lstrip("] :")[:300] if lignes else None
        except OSError:
            return None

    @app.route("/api/surveillance")
    def etat_surveillance():
        e = surveillance.etat(lieux["logs"])
        e.pop("pid", None)
        return jsonify({**e, "empechement": empechement(), "accords": accords(),
                        "cartes": surveillance.cartes() if not e["active"] else [],
                        "erreur": None if e["active"] else derniere_erreur()})

    verrou_surveillance = threading.Lock()

    @app.route("/api/surveillance/demarrer", methods=["POST"])
    @sec.exiger_role("administrateur")
    @sec.exiger_confirmation
    def demarrer_surveillance():
        raison = empechement()
        if raison:
            return refus(raison)
        c = corps_json()
        carte = str(c.get("carte") or "")
        if carte not in [x["nom"] for x in surveillance.cartes()]:     # liste fermée, jamais un texte libre
            return refus("Choisissez une carte réseau dans la liste.")
        commande = [sys.executable, str(racine / "mcp-rachidar"), "surveiller", carte, "--pkexec"]
        if carte not in accords():
            if [c.get(k) for k in ("accord", "informes", "duree")] != ["oui"] * 3:
                return refus("Il faut répondre « oui » aux trois questions avant d'écouter un réseau. Le "
                             "document docs/DONNEES_PERSONNELLES.md explique quoi faire.")
            commande.append("--j-ai-l-accord")
        with verrou_surveillance:
            if surveillance.etat(lieux["logs"])["active"]:
                return refus("Une surveillance tourne déjà.", 409)
            if travail.etat()["en_cours"]:
                return refus("Une analyse est en cours. Attendez qu'elle finisse.", 409)
            fd = os.open(lieux["logs"] / "surveillance.log",
                         os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_NOFOLLOW, 0o600)
            with os.fdopen(fd, "wb") as sortie:
                p = subprocess.Popen(commande, cwd=str(racine), stdin=subprocess.DEVNULL, stdout=sortie,
                                     stderr=subprocess.STDOUT, start_new_session=True)
            threading.Thread(target=p.wait, daemon=True).start()       # pas de processus fantôme
            for _ in range(40):                                        # le temps qu'elle se déclare
                if p.poll() is not None or surveillance.etat(lieux["logs"])["active"]:
                    break
                time.sleep(0.25)
        session.pop("vue", None)
        tracer("surveillance_demandee", interface=carte)
        if p.poll() is not None:
            return refus("La surveillance n'a pas pu démarrer. " + (derniere_erreur() or ""))
        return jsonify({"succes": True, "message": "Tapez le mot de passe de l'ordinateur dans la fenêtre du système."})

    @app.route("/api/surveillance/arreter", methods=["POST"])
    @sec.exiger_role("administrateur")
    @sec.exiger_confirmation
    def arreter_surveillance():
        tracer("arret_surveillance_demande")
        if not surveillance.arreter(lieux["logs"]):
            return refus("Aucune surveillance ne tourne.", 409)
        return jsonify({"succes": True, "message": "Arrêt demandé : les derniers paquets sont analysés."})

    @app.route("/api/demo", methods=["POST"])
    @sec.exiger_role("analyste")
    def demonstration():
        if not travail.reserver("démonstration"):
            return refus("Une analyse est déjà en cours. Attendez qu'elle finisse.", 409)
        # Avec de vrais résultats, la démonstration écrit à part (logs/demo) : on la montre
        # sans toucher au reste. Le bandeau dit toujours ce qu'on regarde.
        session["vue"] = "demo"
        tracer("demonstration_lancee")
        travail.lancer([sys.executable, str(racine / "mcp-rachidar"), "demo"], str(racine))
        return jsonify({"succes": True, "message": "Démonstration commencée."})

    @app.route("/api/vue", methods=["POST"])
    def changer_vue():
        session["vue"] = "demo" if corps_json().get("vue") == "demo" else None
        return jsonify({"succes": True})

    # --- Politique et réglages ----------------------------------------------------------------

    def lire_politique():
        try:
            with open(lieux["politique"], encoding="utf-8") as f:
                d = charger_yaml(f)
        except FileNotFoundError:
            return {}, False
        except (OSError, UnicodeDecodeError, yaml.YAMLError):
            return None, True
        return (d if isinstance(d, dict) else {}), True

    verrou_politique = threading.Lock()

    def modifier_politique(changer):
        """Lit, applique changer(donnees), vérifie, garde l'ancienne version, écrit."""
        with verrou_politique:
            donnees, existe = lire_politique()
            if donnees is None:
                return refus("Votre fichier de politique contient une erreur d'écriture : corrigez-le d'abord "
                             "(policy/ma_politique.yml).", 409)
            avant = suivi_politique.photo(donnees)
            try:
                changer(donnees)
            except ValueError as e:
                return refus(str(e))
            messages = verifier_politique.verifier(donnees)
            erreurs = [t for n, t in messages if n == "ERREUR"]
            if erreurs:
                return refus(" ".join(erreurs[:3]))
            changements = suivi_politique.differences(avant, suivi_politique.photo(donnees))
            if not changements:
                return jsonify({"succes": True, "message": "Rien n'a changé.", "attentions": []})
            os.makedirs(lieux["politique"].parent, exist_ok=True)
            if existe:
                histo = lieux["politique"].parent / "historique"
                os.makedirs(histo, mode=0o700, exist_ok=True)
                copie = histo / f"{datetime.now():%Y-%m-%d_%Hh%Mm%S_%f}.yml"
                with os.fdopen(os.open(copie, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "wb") as f:
                    f.write(lieux["politique"].read_bytes())
            tmp = lieux["politique"].with_suffix(".tmp")
            with os.fdopen(os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600), "w", encoding="utf-8") as f:
                f.write(EN_TETE_POLITIQUE + yaml.safe_dump(donnees, allow_unicode=True, sort_keys=False))
            os.replace(tmp, lieux["politique"])
            for c in changements[:20]:
                tracer("politique_modifiee", changement=c)
            return jsonify({"succes": True, "message": "Enregistré. La prochaine analyse en tiendra compte.",
                            "attentions": [t for n, t in messages if n == "ATTENTION"]})

    @app.route("/api/politique")
    def voir_politique():
        donnees, existe = lire_politique()
        if donnees is None:
            return jsonify({"existe": True, "illisible": True, "serveurs": [], "reglages": [], "messages": [
                t for _n, t in verifier_politique.verifier_fichier(str(lieux["politique"]))]})
        reglages = []
        for i, (cle, sous, genre, conseil, titre, texte) in enumerate(REGLAGES):
            bloc = donnees.get(cle)
            v = (bloc.get(sous) if isinstance(bloc, dict) else None) if sous else bloc
            reglages.append({"numero": i, "type": genre, "titre": titre, "texte": texte, "conseil": conseil,
                             "valeur": conseil if v is None else v, "modifie": v is not None and v != conseil})
        serveurs = donnees.get("serveurs")
        return jsonify({
            "existe": existe, "illisible": False, "reglages": reglages,
            "serveurs": [{k: s.get(k) for k in ("nom", "ip", "port", "noms_dns", "responsable", "outils_autorises",
                                                "sorties_autorisees")}
                         for s in (serveurs if isinstance(serveurs, list) else []) if isinstance(s, dict)],
            "messages": [t for n, t in verifier_politique.verifier(donnees) if n in ("ERREUR", "ATTENTION")] if existe else [],
        })

    @app.route("/api/politique/serveur", methods=["POST"])
    @sec.exiger_role("administrateur")
    @sec.exiger_confirmation
    def enregistrer_serveur():
        c = corps_json()

        def changer(donnees):
            s = serveur_depuis(c)
            liste = donnees.get("serveurs") or []
            if not isinstance(liste, list):
                raise ValueError("La liste des serveurs du fichier est mal écrite : corrigez-la d'abord.")
            rang = c.get("rang")
            if rang is None:
                liste.append(s)
            elif isinstance(rang, int) and 0 <= rang < len(liste) and isinstance(liste[rang], dict) \
                    and str(liste[rang].get("nom")) == str(c.get("ancien_nom")):
                liste[rang] = s
            else:
                raise ValueError("La politique a changé entre-temps. Rechargez la page et recommencez.")
            donnees["serveurs"] = liste
        return modifier_politique(changer)

    @app.route("/api/politique/retirer", methods=["POST"])
    @sec.exiger_role("administrateur")
    @sec.exiger_confirmation
    def retirer_serveur():
        c = corps_json()

        def changer(donnees):
            liste, rang = donnees.get("serveurs"), c.get("rang")
            if not (isinstance(liste, list) and isinstance(rang, int) and 0 <= rang < len(liste)
                    and isinstance(liste[rang], dict) and str(liste[rang].get("nom")) == str(c.get("nom"))):
                raise ValueError("La politique a changé entre-temps. Rechargez la page et recommencez.")
            del liste[rang]
        return modifier_politique(changer)

    @app.route("/api/politique/reglage", methods=["POST"])
    @sec.exiger_role("administrateur")
    @sec.exiger_confirmation
    def changer_reglage():
        c = corps_json()

        def changer(donnees):
            n = c.get("numero")
            if not isinstance(n, int) or not 0 <= n < len(REGLAGES):
                raise ValueError("Réglage inconnu.")
            cle, sous, genre, conseil, _t, _e = REGLAGES[n]
            if c.get("retablir"):
                v = conseil
            elif genre == "liste":
                v = _liste(c.get("valeur"))
            else:
                try:
                    v = int(str(c.get("valeur")).strip())
                except ValueError:
                    raise ValueError("Entrez un nombre entier.") from None
                if not 1 <= v <= 10 ** 8:
                    raise ValueError("Ce nombre n'a pas de sens ici.")
            if sous:
                if not isinstance(donnees.get(cle), dict):
                    donnees[cle] = {}
                donnees[cle][sous] = v
            else:
                donnees[cle] = v
        return modifier_politique(changer)

    # --- Comptes ----------------------------------------------------------------------------------

    @app.route("/api/comptes")
    @sec.exiger_role("administrateur")
    def lister_comptes():
        return jsonify({"moi": session.get("utilisateur"), "comptes": [
            {"nom": n, "role": c.get("role"), "secours": bool(c.get("secours"))}
            for n, c in sorted(comptes()._lire().items())]})

    @app.route("/api/comptes/<action>", methods=["POST"])
    @sec.exiger_role("administrateur")
    @sec.exiger_confirmation
    def agir_sur_un_compte(action):
        c, tous = corps_json(), comptes()._lire()
        nom, role = str(c.get("nom") or "").strip(), c.get("role")
        moi = session.get("utilisateur")
        admins = [n for n, x in tous.items() if x.get("role") == "administrateur"]
        if action == "creer":
            if not NOM_COMPTE.fullmatch(nom):
                return refus("Le nom : 32 caractères au plus, lettres sans accent, chiffres, point, tiret.")
            if nom.casefold() in {n.casefold() for n in tous}:
                return refus("Ce nom est déjà pris.")
            if role not in sec.ROLES:
                return refus("Choisissez un rôle.")
            code = comptes().inviter(nom, role)
            tracer("compte_cree", compte=nom, role_donne=role)
            return jsonify({"succes": True, "code": code, "message": f"Compte « {nom} » créé."})
        if nom not in tous:
            return refus("Ce compte n'existe plus.", 404)
        if action == "reinitialiser":
            if nom == moi:
                return refus("Pour vous-même, utilisez « Mot de passe oublié ? » sur la page de connexion.")
            code = comptes().inviter(nom, tous[nom]["role"])
            tracer("compte_reinitialise", compte=nom)
            return jsonify({"succes": True, "code": code, "message": f"L'ancien mot de passe de « {nom} » ne marche plus."})
        if nom == moi:
            return refus("Vous ne pouvez pas retirer ou changer votre propre compte : demandez à un autre "
                         "administrateur.")
        if tous[nom].get("role") == "administrateur" and len(admins) < 2:
            return refus("Il faut garder au moins un administrateur.")
        if action == "supprimer":
            comptes().supprimer(nom)
            tracer("compte_supprime", compte=nom)
            return jsonify({"succes": True, "message": f"Compte « {nom} » supprimé ; ses sessions sont fermées."})
        if action == "role":
            if role not in sec.ROLES:
                return refus("Choisissez un rôle.")
            comptes().changer_role(nom, role)
            tracer("compte_role_change", compte=nom, role_donne=role)
            return jsonify({"succes": True, "message": f"« {nom} » est maintenant {role}."})
        return refus("Action inconnue.", 404)

    # --- Premier lancement -------------------------------------------------------------------------
    # Sans compte, n'importe qui sur la machine pourrait se déclarer administrateur avant la
    # bonne personne. La page n'accepte donc que la CLÉ D'ACCUEIL tirée au hasard par le
    # lanceur (./mcp-rachidar lancer), présente dans l'adresse ouverte par l'icône : une seule
    # utilisation, 15 minutes, depuis cette machine seulement.

    def cle_valable(donnee):
        return bool(cle_accueil["cle"]) and time.monotonic() < cle_accueil["fin"] \
            and sec.adresse_normalisee(request.remote_addr or "?") == "locale" \
            and sec.jetons_egaux(donnee, cle_accueil["cle"])

    verrou_accueil = threading.Lock()

    @app.route("/bienvenue", methods=["GET", "POST"])
    def bienvenue():
        if comptes()._lire():
            return redirect("/connexion")
        if request.method == "GET" and request.args.get("cle"):
            # La clé quitte tout de suite la barre d'adresse (et l'historique ne garde qu'une
            # clé bientôt morte) : elle passe dans la session.
            session["cle_accueil"] = request.args["cle"][:100]
            return redirect("/bienvenue")
        if not cle_valable(session.get("cle_accueil")):
            return render_template("refus.html", titre="Premier lancement", texte=(
                "Aucun compte n'existe encore. Pour créer le premier, ouvrez MCP-RachiDAR par son icône. S'il est "
                "déjà ouvert : clic droit sur l'icône, « Arrêter », puis double-clic. Sans icône, tapez "
                "./mcp-rachidar compte ajouter NOM administrateur dans un terminal.")), 403

        def page(erreur=None, nom="", usage="pc"):
            return render_template("bienvenue.html", jeton_csrf=sec.jeton_avant_connexion(), erreur=erreur,
                                   nom=nom, usage=usage), (400 if erreur else 200)
        if request.method == "GET":
            return page()
        nom, mdp = request.form.get("nom", "").strip(), request.form.get("mot_de_passe", "")
        usage = request.form.get("usage") if request.form.get("usage") in ("pc", "serveur", "zeek") else "pc"
        if not sec.jetons_egaux(request.form.get("jeton_csrf", ""), session.get("jeton_csrf")):
            return page("Page expirée, recommencez.")
        if not NOM_COMPTE.fullmatch(nom):
            return page("Le nom : 32 caractères au plus, lettres sans accent, chiffres, point, tiret.", "", usage)
        if mdp != request.form.get("confirmation", ""):
            return page("Les deux mots de passe ne sont pas identiques.", nom, usage)
        if len(mdp) < 12:
            return page("Le mot de passe doit avoir 12 caractères au moins.", nom, usage)
        with verrou_accueil:                  # deux envois simultanés : un seul premier compte
            if comptes()._lire() or not cle_valable(session.get("cle_accueil")):
                return redirect("/connexion")
            code = comptes().ajouter(nom, mdp, "administrateur")
            cle_accueil["cle"] = None
        try:
            # Simple préférence : si elle ne s'écrit pas (dossier absent, disque plein), la page
            # doit QUAND MÊME montrer le code de secours, affiché une seule fois.
            os.makedirs(lieux["logs"], mode=0o700, exist_ok=True)
            fd = os.open(lieux["logs"] / "installation.json", os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
            with os.fdopen(fd, "w", encoding="utf-8") as f:
                json.dump({"usage": usage}, f)
        except OSError:
            pass
        sec.ouvrir_session(nom, "administrateur", comptes().etat(nom)[1])
        tracer("premier_compte_cree", compte=nom, usage=usage)
        return render_template("bienvenue.html", code=code, nom=nom)

    @app.route("/api/accueil")
    def accueil():
        try:
            with open(lieux["logs"] / "installation.json", encoding="utf-8") as f:
                usage = json.load(f).get("usage")
        except (OSError, ValueError, AttributeError):
            usage = None
        donnees, existe = lire_politique()
        return jsonify({"usage": usage, "politique": existe, "origine": origine(), "analyse": travail.etat(),
                        "serveurs_declares": len((donnees or {}).get("serveurs") or []),
                        "comptes": len(comptes()._lire())})
