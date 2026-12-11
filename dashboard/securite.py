"""
MCP-RachiDAR, M10.2 : sécurité du tableau de bord.

Avant M10.2 (auto-pentest, score A) : aucune authentification, aucun jeton CSRF,
aucun en-tête de sécurité, aucun contrôle du Host. Le tableau de bord, qui écoute
sur 127.0.0.1, était lui-même exposé au rebinding DNS que MCP-RachiDAR détecte
chez les autres : une page piégée lisait les constats et arrêtait un conteneur.

Contrôles appliqués à CHAQUE requête, dans cet ordre :
  1. Host autorisé (sinon 421) : coupe le rebinding DNS ;
  2. session authentifiée (sinon 401 pour l'API, renvoi vers /connexion sinon) ;
  3. jeton CSRF pour toute requête qui modifie quelque chose (sinon 403) ;
puis, sur chaque réponse, les en-têtes de sécurité (CSP stricte, cadrage interdit...).
Rôles : lecteur (lecture) < analyste (surveiller, inventorier) < administrateur
(isoler). Aucune dépendance nouvelle : Flask et Werkzeug (déjà requis).
"""

import hashlib
import hmac
import json
import os
import secrets
import time
from functools import wraps
from urllib.parse import urlsplit

from flask import jsonify, redirect, request, session
from werkzeug.security import check_password_hash, generate_password_hash

ROLES = {"lecteur": 1, "analyste": 2, "administrateur": 3}
ECHECS_MAX = 5                  # échecs de connexion avant verrouillage
ECHECS_MAX_ADRESSE = 20         # échecs, tous comptes confondus, depuis une adresse
ECHECS_MEMOIRE = 10000          # couples suivis au plus
VERROU_SECONDES = 15 * 60
METHODES_SURES = ("GET", "HEAD", "OPTIONS")
PUBLIQUES = ("connexion", "static")      # seules routes accessibles sans session
# Hachage LEURRE calculé une fois : vérifié pour un compte inconnu, pour que la
# réponse prenne le même temps qu'un compte existant (ne pas révéler les comptes).
_LEURRE = generate_password_hash(secrets.token_hex(16), method="scrypt")

# Politique de contenu : AUCUN script en ligne ni venu d'un tiers (le script de
# la page et vis.js sont servis par le tableau de bord lui-même). Les styles en
# ligne restent permis (attributs style de la page et de vis.js).
CSP = ("default-src 'none'; script-src 'self'; style-src 'self' 'unsafe-inline'; "
       "img-src 'self' data:; connect-src 'self'; font-src 'self'; "
       "frame-ancestors 'none'; base-uri 'none'; form-action 'self'")


class Comptes:
    """Comptes lus dans un fichier JSON HORS du dépôt (jamais versionné) :
    {"nom": {"hash": "<scrypt>", "role": "lecteur|analyste|administrateur"}}."""

    def __init__(self, chemin):
        self.chemin = chemin
        self.echecs = {}        # clé (nom ou adresse) -> (nombre, début), en mémoire

    def _lire(self):
        try:
            with open(self.chemin, encoding="utf-8") as f:
                return json.load(f)
        except (OSError, ValueError):
            return {}

    def ajouter(self, nom, mot_de_passe, role):
        if role not in ROLES:
            raise ValueError(f"rôle inconnu : {role}")
        if len(mot_de_passe) < 12:
            raise ValueError("mot de passe trop court (12 caractères au moins)")
        comptes = self._lire()
        comptes[nom] = {"hash": generate_password_hash(mot_de_passe, method="scrypt"), "role": role}
        self._ecrire(comptes)

    def supprimer(self, nom):
        comptes = self._lire()
        if nom not in comptes:
            raise ValueError(f"compte inconnu : {nom}")
        del comptes[nom]
        self._ecrire(comptes)

    def _ecrire(self, comptes):
        dossier = os.path.dirname(os.path.abspath(self.chemin))
        os.makedirs(dossier, mode=0o700, exist_ok=True)
        tmp = self.chemin + ".tmp"
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)   # lisible par le seul propriétaire
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            json.dump(comptes, f, ensure_ascii=False, indent=1)
        os.replace(tmp, self.chemin)

    def etat(self, nom):
        """(rôle, marque) d'un compte, ou None s'il n'existe plus. La marque change avec
        le mot de passe : une session ouverte avant ce changement n'est plus valable."""
        c = self._lire().get(nom)
        if not c:
            return None
        return c["role"], hashlib.sha256(c["hash"].encode()).hexdigest()[:16]

    def verrouille(self, cle):
        n, debut = self.echecs.get(cle, (0, 0.0))
        maxi = ECHECS_MAX_ADRESSE if cle[0] == "adresse" else ECHECS_MAX
        if n >= maxi and time.time() - debut < VERROU_SECONDES:
            return True
        if n >= maxi:
            self.echecs.pop(cle, None)          # verrou expiré
        return False

    def _echec(self, cle):
        if len(self.echecs) >= ECHECS_MEMOIRE and cle not in self.echecs:
            self.echecs.pop(next(iter(self.echecs)))        # borne la mémoire
        n, debut = self.echecs.get(cle, (0, time.time()))
        self.echecs[cle] = (n + 1, debut if n else time.time())

    def verifier(self, nom, mot_de_passe, adresse):
        """Rôle si les identifiants sont bons, sinon None.

        Le verrouillage vaut par COUPLE (compte, adresse), et par adresse au-delà de
        20 échecs. M10 (audit, constat 10) : avant, cinq échecs sur n'importe quel compte
        verrouillaient l'adresse, or derrière 127.0.0.1 tout le monde a la même : une
        faute de frappe répétée d'un collègue bloquait l'administrateur."""
        compte, adresse = ("compte", nom, adresse), ("adresse", adresse)
        if self.verrouille(compte) or self.verrouille(adresse):
            return None
        c = self._lire().get(nom)
        if c and check_password_hash(c["hash"], mot_de_passe):
            self.echecs.pop(compte, None)
            self.echecs.pop(adresse, None)
            return c["role"]
        if not c:
            check_password_hash(_LEURRE, mot_de_passe)   # même durée qu'un vrai compte
        self._echec(compte)
        self._echec(adresse)
        return None


def _hote(entete):
    """Nom de l'en-tête Host sans le port (IPv6 entre crochets comprise)."""
    h = (entete or "").strip().lower()
    if h.startswith("["):
        return h[1:h.find("]")] if "]" in h else h
    return h.rsplit(":", 1)[0] if h.count(":") == 1 else h


def jetons_egaux(recu, attendu):
    """Comparaison de jetons CSRF. Un jeton attendu VIDE ne vaut jamais (audit du
    2026-12-10, constat 10 : sans session, « "" == "" » ouvrait le contrôle)."""
    attendu = str(attendu or "")
    return bool(attendu) and hmac.compare_digest(str(recu or "").encode(), attendu.encode())


def origine_acceptable(hotes):
    """Si le navigateur annonce l'origine de la requête, elle doit être la nôtre."""
    origine = request.headers.get("Origin")
    if not origine:
        return True                       # absent : le jeton CSRF décide
    return _hote(urlsplit(origine).netloc) in hotes


def installer(app, hotes_autorises, tls=False, comptes=None):
    """Branche les contrôles sur l'application Flask. comptes : fonction qui rend
    l'objet Comptes (la session est revérifiée à chaque requête)."""
    hotes = {h.strip().lower() for h in hotes_autorises if h.strip()}
    # Clé de session : FLASK_SECRET_KEY (.env) ; à défaut, tirée au hasard au
    # démarrage (les sessions ne survivent alors pas à un redémarrage).
    app.secret_key = os.environ.get("FLASK_SECRET_KEY") or secrets.token_hex(32)
    app.config.update(SESSION_COOKIE_NAME="mcp_rachidar_session", SESSION_COOKIE_HTTPONLY=True,
                      SESSION_COOKIE_SAMESITE="Strict", SESSION_COOKIE_SECURE=bool(tls),
                      PERMANENT_SESSION_LIFETIME=8 * 3600, MAX_CONTENT_LENGTH=64 * 1024)

    @app.before_request
    def _controles():
        if _hote(request.host) not in hotes:
            return jsonify({"erreur": "hôte non autorisé"}), 421
        if request.method not in METHODES_SURES and not origine_acceptable(hotes):
            return jsonify({"erreur": "origine non autorisée"}), 403
        if request.endpoint in PUBLIQUES:
            return None
        if "utilisateur" in session and comptes is not None:
            # M10 (audit, constat 15) : compte supprimé, rôle retiré ou mot de passe
            # changé prennent effet TOUT DE SUITE, pas à l'expiration (8 h).
            etat = comptes().etat(session["utilisateur"])
            if etat is None or session.get("marque") != etat[1]:
                session.clear()
            else:
                session["role"] = etat[0]
        if "utilisateur" not in session:
            if request.path.startswith("/api/"):
                return jsonify({"erreur": "authentification requise"}), 401
            return redirect("/connexion")
        if request.method not in METHODES_SURES:
            jeton = request.headers.get("X-CSRF-Token") or request.form.get("jeton_csrf", "")
            if not jetons_egaux(jeton, session.get("jeton_csrf")):
                return jsonify({"erreur": "jeton CSRF invalide"}), 403
        return None

    @app.after_request
    def _entetes(reponse):
        reponse.headers["Content-Security-Policy"] = CSP
        reponse.headers["X-Frame-Options"] = "DENY"
        reponse.headers["X-Content-Type-Options"] = "nosniff"
        reponse.headers["Referrer-Policy"] = "no-referrer"
        reponse.headers["Cross-Origin-Opener-Policy"] = "same-origin"
        if request.path.startswith("/api/"):
            reponse.headers["Cache-Control"] = "no-store"
        if tls:
            reponse.headers["Strict-Transport-Security"] = "max-age=31536000"
        return reponse

    @app.errorhandler(500)
    def _erreur(_e):
        # Jamais de détail interne vers le client ; le détail reste dans le journal.
        return jsonify({"erreur": "erreur interne"}), 500


def ouvrir_session(nom, role, marque=""):
    """Session NEUVE à la connexion (contre la fixation de session)."""
    session.clear()
    session.permanent = True
    session.update(utilisateur=nom, role=role, marque=marque, jeton_csrf=secrets.token_urlsafe(32))


def jeton_avant_connexion():
    """Jeton CSRF du formulaire de connexion (session encore anonyme)."""
    if "jeton_csrf" not in session:
        session["jeton_csrf"] = secrets.token_urlsafe(32)
    return session["jeton_csrf"]


def exiger_role(minimum):
    """Décorateur : rôle suffisant, sinon 403."""
    def deco(fonction):
        @wraps(fonction)
        def enveloppe(*a, **k):
            if ROLES.get(session.get("role"), 0) < ROLES[minimum]:
                return jsonify({"succes": False, "message": f"rôle « {minimum} » requis"}), 403
            return fonction(*a, **k)
        return enveloppe
    return deco
