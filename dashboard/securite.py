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
import re
import secrets
import shutil
import subprocess
import threading
import time
from functools import wraps
from urllib.parse import urlsplit

from flask import jsonify, redirect, render_template, request, session
from werkzeug.security import check_password_hash, generate_password_hash

ROLES = {"lecteur": 1, "analyste": 2, "administrateur": 3}
ECHECS_MAX = 5                  # échecs de connexion avant verrouillage
ECHECS_MAX_ADRESSE = 20         # échecs, tous comptes confondus, depuis une adresse
ECHECS_MEMOIRE = 10000          # couples suivis au plus
VERROU_SECONDES = 15 * 60
SESSION_INACTIVITE = 30 * 60    # déconnexion après 30 min sans requête (pentest W4, H16)
SESSION_MAX = 8 * 3600          # et au plus 8 h après la connexion, quoi qu'il arrive
METHODES_SURES = ("GET", "HEAD", "OPTIONS")
PUBLIQUES = ("connexion", "mot_de_passe_oublie", "code_a_l_ecran", "bienvenue", "static")   # seules routes sans session
CONFIRMATION_SECONDES = 5 * 60  # durée pendant laquelle le mot de passe retapé vaut accord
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
        self.echecs = {}        # clé (compte ou adresse) -> (nombre d'échecs, date du dernier)
        self._verrou = threading.Lock()
        self.derniere_attente = 0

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
        return self._poser_code(comptes, nom)

    # --- Mot de passe oublié -------------------------------------------------------------
    # Pas d'e-mail : l'outil n'envoie rien hors de la machine. Deux preuves d'identité :
    # la session ouverte sur l'ordinateur (icône, « Mot de passe oublié ») ou un CODE DE
    # SECOURS, montré une fois et utilisable une fois. Il vaut 100 bits de hasard : le
    # deviner est hors de portée, et les essais sont ralentis comme ceux du mot de passe.

    def _poser_code(self, comptes, nom):
        """Écrit les comptes avec un nouveau code de secours pour `nom` ; rend ce code."""
        alphabet = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789"          # sans I, O, 0, 1 : trop proches
        brut = "".join(secrets.choice(alphabet) for _ in range(20))
        comptes[nom]["secours"] = hashlib.sha256(brut.encode()).hexdigest()
        self._ecrire(comptes)
        return "-".join(brut[i:i + 5] for i in range(0, 20, 5))

    def inviter(self, nom, role):
        """Compte (nouveau ou existant) au mot de passe INCONNU DE TOUS ; rend le code de
        secours. L'administrateur donne ce code à la personne, qui choisit elle-même son mot
        de passe (« Mot de passe oublié ? ») : il ne le connaît donc jamais."""
        code = self.ajouter(nom, secrets.token_urlsafe(48), role)
        self.debloquer(nom)
        with self._verrou:
            self.echecs.pop(("secours", nom), None)
        return code

    def changer_role(self, nom, role):
        if role not in ROLES:
            raise ValueError(f"rôle inconnu : {role}")
        comptes = self._lire()
        comptes[nom]["role"] = role
        self._ecrire(comptes)

    def changer_mot_de_passe(self, nom, mot_de_passe):
        """Nouveau mot de passe, même rôle. Rend le nouveau code de secours. Les sessions
        ouvertes de ce compte tombent (la marque dépend du mot de passe)."""
        c = self._lire().get(nom)
        if not c:
            raise ValueError(f"compte inconnu : {nom}")
        code = self.ajouter(nom, mot_de_passe, c["role"])
        self.debloquer(nom)
        return code

    def recuperer(self, nom, code, mot_de_passe, adresse):
        """Change le mot de passe contre un code de secours : nouveau code, ou None.
        Même réponse pour un compte inconnu, un mauvais code ou un compte sans code."""
        adresse = adresse_normalisee(adresse)
        cles = [("secours", nom)] + ([("adresse", adresse)] if adresse != "locale" else [])
        with self._verrou:
            self.derniere_attente = max(self.attente(c) for c in cles)
            if self.derniere_attente:
                return None
            for c in cles:
                self._echec(c)
        brut = "".join(x for x in str(code).upper() if x.isalnum())
        attendu = (self._lire().get(nom) or {}).get("secours") or ""
        donne = hashlib.sha256(brut.encode()).hexdigest()
        if not hmac.compare_digest(donne, attendu or "0" * 64) or not attendu:
            return None
        nouveau = self.changer_mot_de_passe(nom, mot_de_passe)
        with self._verrou:
            for c in cles:
                self.echecs.pop(c, None)
        return nouveau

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

    # --- Limitation des essais (pentest du 2026-12-15, W1 à W3) -------------------------
    # Avant : verrou par adresse (20 échecs bloquaient TOUS les comptes, car tout le
    # monde arrive par 127.0.0.1) ; une autre adresse de 127.0.0.0/8 contournait tout ;
    # des essais simultanés passaient tous avant que le compteur ne bouge.
    # Maintenant : 1) toutes les adresses locales (127.0.0.0/8, ::1) comptent pour une
    # seule ; 2) on RALENTIT au lieu de bloquer : après 5 échecs sur un compte, chaque
    # nouvel essai doit attendre 2, 4, 8... secondes (15 min au plus) ; un collègue qui se
    # trompe ne bloque donc personne durablement, et la force brute devient inutile ;
    # 3) l'essai est RÉSERVÉ sous verrou avant de vérifier le mot de passe : des essais
    # simultanés ne peuvent plus dépasser la limite.

    def attente(self, cle):
        """Secondes à attendre avant le prochain essai pour cette clé (0 : essai permis)."""
        n, dernier = self.echecs.get(cle, (0, 0.0))
        maxi = ECHECS_MAX_ADRESSE if cle[0] == "adresse" else ECHECS_MAX
        if n < maxi:
            return 0
        delai = min(VERROU_SECONDES, 2 ** (n - maxi + 1))
        reste = dernier + delai - time.time()
        return max(0, int(reste + 0.999))

    def verrouille(self, cle):
        return self.attente(cle) > 0

    def _echec(self, cle):
        if len(self.echecs) >= ECHECS_MEMOIRE and cle not in self.echecs:
            self.echecs.pop(next(iter(self.echecs)))        # borne la mémoire
        n, _ = self.echecs.get(cle, (0, 0.0))
        self.echecs[cle] = (n + 1, time.time())

    def verifier(self, nom, mot_de_passe, adresse):
        """Rôle si les identifiants sont bons, sinon None (voir aussi derniere_attente)."""
        adresse = adresse_normalisee(adresse)
        cles = [("compte", nom)]
        if adresse != "locale":
            # Une adresse distante (mode serveur) a sa propre limite, tous comptes confondus.
            cles.append(("adresse", adresse))
        with self._verrou:
            self.derniere_attente = max(self.attente(c) for c in cles)
            if self.derniere_attente:
                return None
            for c in cles:                      # réservation AVANT la vérification
                self._echec(c)
        c = self._lire().get(nom)
        ok = bool(c) and check_password_hash(c["hash"], mot_de_passe)
        if not c:
            check_password_hash(_LEURRE, mot_de_passe)   # même durée qu'un vrai compte
        if ok:
            with self._verrou:
                for cle in cles:
                    self.echecs.pop(cle, None)
            return c["role"]
        return None

    def debloquer(self, nom):
        with self._verrou:
            self.echecs.pop(("compte", nom), None)


def identite_confirmee():
    """Le mot de passe de l'ordinateur, demandé par la fenêtre du SYSTÈME (pkexec).

    On ne fait exécuter que « true », qui ne fait rien : seule la réponse oui ou non nous
    intéresse. L'outil ne voit jamais ce mot de passe."""
    vrai = shutil.which("true")
    if not vrai or not shutil.which("pkexec"):
        return False
    try:
        return subprocess.run(["pkexec", vrai], stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                              stderr=subprocess.DEVNULL, timeout=120).returncode == 0
    except (OSError, subprocess.TimeoutExpired):
        return False


class CodeEcran:
    """Code à usage unique affiché sur l'écran de la machine (mot de passe oublié).

    Être devant l'écran ne suffit PAS : un ordinateur laissé ouvert aurait suffi pour prendre
    le compte (remarque d'AGRO, 2026-12-16). Le code n'est montré qu'après le mot de passe de
    l'ORDINATEUR (identite_confirmee). Un seul code à la fois, 5 minutes, 5 essais."""
    DUREE, ESSAIS, PAUSE = 5 * 60, 5, 30

    def __init__(self):
        self._verrou = threading.Lock()
        self._code, self._fin, self._essais, self._dernier = None, 0.0, 0, -1e9

    def annuler(self):
        with self._verrou:
            self._code = None

    def activer(self):
        """Le code vient d'être montré : il devient utilisable, pour 5 minutes."""
        with self._verrou:
            self._fin = time.monotonic() + self.DUREE

    def nouveau(self):
        """Code neuf, INUTILISABLE avant activer(), ou None si le précédent date de moins de 30 s (pas de pluie de fenêtres)."""
        with self._verrou:
            maintenant = time.monotonic()
            if maintenant - self._dernier < self.PAUSE:
                return None
            self._code = f"{secrets.randbelow(10 ** 6):06d}"
            self._fin, self._essais, self._dernier = -1e9, 0, maintenant
            return self._code

    def verifier(self, propose):
        with self._verrou:
            if self._code is None or time.monotonic() > self._fin:
                return False
            self._essais += 1
            bon = hmac.compare_digest("".join(str(propose).split()).encode(), self._code.encode())
            if bon or self._essais >= self.ESSAIS:
                self._code = None                  # servi, ou trop d'essais : il meurt
            return bon


def adresse_normalisee(adresse):
    """Toutes les adresses de la boucle locale sont UNE seule origine (W2)."""
    import ipaddress
    try:
        ip = ipaddress.ip_address(str(adresse).split("%")[0])
    except ValueError:
        return str(adresse)
    if ip.is_loopback or (getattr(ip, "ipv4_mapped", None) and ip.ipv4_mapped.is_loopback):
        return "locale"
    return str(ip)


_FORME_HOTE = re.compile(r"(\[[0-9A-Fa-f:.]+\]|[A-Za-z0-9._-]+)(:[0-9]{1,5})?")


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
    """Si le navigateur annonce l'origine de la requête, elle doit être EXACTEMENT la nôtre :
    même schéma, hôte autorisé ET même port (pentest W11 : avant, une page servie sur un
    autre port de localhost passait ce contrôle)."""
    origine = request.headers.get("Origin")
    if not origine:
        return True                       # absent : le jeton CSRF décide
    o = urlsplit(origine)
    if o.scheme != request.scheme or _hote(o.netloc) not in hotes:
        return False
    def port(netloc, schema):
        fin = netloc.rsplit("]", 1)[-1]
        return fin.rsplit(":", 1)[1] if ":" in fin else ("443" if schema == "https" else "80")
    return port(o.netloc, o.scheme) == port(request.host, request.scheme)


def refuser(message, code, titre="Cette page n'a pas pu s'ouvrir", texte=None):
    """Refus lisible : une PAGE pour une personne, du JSON pour un programme.

    Signalé par AGRO le 2026-12-16 : un refus affichait du JSON brut sur fond noir."""
    if request.path.startswith("/api/") or "text/html" not in request.headers.get("Accept", ""):
        return jsonify({"erreur": message}), code
    return render_template("refus.html", titre=titre, texte=texte or message), code


def installer(app, hotes_autorises, tls=False, comptes=None):
    """Branche les contrôles sur l'application Flask. comptes : fonction qui rend
    l'objet Comptes (la session est revérifiée à chaque requête)."""
    hotes = {h.strip().lower() for h in hotes_autorises if h.strip()}
    # Clé de session : FLASK_SECRET_KEY (.env) ; à défaut, tirée au hasard au
    # démarrage (les sessions ne survivent alors pas à un redémarrage).
    app.secret_key = os.environ.get("FLASK_SECRET_KEY") or secrets.token_hex(32)
    app.config.update(SESSION_COOKIE_NAME="mcp_rachidar_session", SESSION_COOKIE_HTTPONLY=True,
                      SESSION_COOKIE_SAMESITE="Strict", SESSION_COOKIE_SECURE=bool(tls),
                      PERMANENT_SESSION_LIFETIME=SESSION_MAX, MAX_CONTENT_LENGTH=64 * 1024)

    @app.before_request
    def _controles():
        session.permanent = False          # cookie de navigation : fermé avec le navigateur
        # Forme exacte exigée (pentest W14) : « localhost:evil », « localhost:80@evil » ou un
        # en-tête Host absent passaient. Aucun navigateur ne les envoie : on refuse.
        hote_recu = request.headers.get("Host", "")
        if not _FORME_HOTE.fullmatch(hote_recu) or _hote(hote_recu) not in hotes:
            return refuser("hôte non autorisé", 421, texte="Cette adresse n'est pas celle de "
                           "l'outil. Ouvrez MCP-RachiDAR par son icône, ou à l'adresse donnée par "
                           "votre administrateur.")
        if request.method not in METHODES_SURES and not origine_acceptable(hotes):
            return refuser("origine non autorisée", 403, texte="La demande ne venait pas d'une page "
                           "de l'outil : elle a été refusée par sécurité. Revenez à l'accueil et "
                           "recommencez.")
        if request.endpoint in PUBLIQUES:
            if request.endpoint == "connexion" and comptes is not None and not comptes()._lire():
                return redirect("/bienvenue")      # premier lancement : rien à quoi se connecter
            return None
        if "utilisateur" in session and not session_vivante():
            session.clear()                # déconnectée, expirée ou serveur redémarré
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
                return refuser("jeton CSRF invalide", 403, texte="Votre page était ouverte depuis "
                               "trop longtemps. Revenez à l'accueil et recommencez.")
        return None

    @app.after_request
    def _entetes(reponse):
        reponse.headers["Content-Security-Policy"] = CSP
        reponse.headers["X-Frame-Options"] = "DENY"
        reponse.headers["X-Content-Type-Options"] = "nosniff"
        # « same-origin » et non « no-referrer » : avec ce dernier, le navigateur annonce
        # « Origin: null » pour NOTRE formulaire (norme Fetch), et notre contrôle d'origine
        # refusait toute connexion, même avec le bon mot de passe (défaut trouvé par AGRO le
        # 2026-12-16). Rien ne fuit pour autant : vers un autre site, rien n'est envoyé.
        reponse.headers["Referrer-Policy"] = "same-origin"
        reponse.headers["Cross-Origin-Opener-Policy"] = "same-origin"
        if request.path.startswith("/api/") or request.endpoint in PUBLIQUES[:-1]:
            reponse.headers["Cache-Control"] = "no-store"
        if tls:
            reponse.headers["Strict-Transport-Security"] = "max-age=31536000"
        return reponse

    @app.errorhandler(500)
    def _erreur(_e):
        # Jamais de détail interne vers le client ; le détail reste dans le journal.
        return refuser("erreur interne", 500, titre="Une erreur est survenue",
                       texte="L'outil a rencontré un problème. Le détail est dans logs/tableau.log.")


# --- Sessions tenues CÔTÉ SERVEUR (pentest W4) ---------------------------------------
# Avant : le cookie signé se suffisait à lui-même. Une copie prise avant « Se
# déconnecter » restait valable 8 h, prolongées à chaque requête. Maintenant, chaque
# session a un identifiant connu du serveur : la déconnexion le supprime, et une copie
# du cookie ne vaut plus rien. Un redémarrage du tableau de bord ferme toutes les
# sessions (il faut se reconnecter : c'est voulu).
_SESSIONS = {}                       # identifiant -> {"nom", "debut", "vu"}
_SESSIONS_VERROU = threading.Lock()


def session_vivante():
    sid = session.get("sid")
    maintenant = time.time()
    with _SESSIONS_VERROU:
        info = _SESSIONS.get(sid) if sid else None
        if (not info or info["nom"] != session.get("utilisateur")
                or maintenant - info["vu"] > SESSION_INACTIVITE
                or maintenant - info["debut"] > SESSION_MAX):
            _SESSIONS.pop(sid, None)
            return False
        info["vu"] = maintenant
        return True


def ouvrir_session(nom, role, marque=""):
    """Session NEUVE à la connexion (contre la fixation de session)."""
    session.clear()
    session.permanent = False
    sid = secrets.token_urlsafe(32)
    with _SESSIONS_VERROU:
        maintenant = time.time()
        # Ménage : sessions expirées (la mémoire reste bornée).
        for vieux in [k for k, v in _SESSIONS.items() if maintenant - v["vu"] > SESSION_INACTIVITE]:
            _SESSIONS.pop(vieux, None)
        _SESSIONS[sid] = {"nom": nom, "debut": maintenant, "vu": maintenant}
    session.update(utilisateur=nom, role=role, marque=marque, sid=sid,
                   jeton_csrf=secrets.token_urlsafe(32))


def enregistrer_session_de_test(nom):
    """Pour les tests seulement : une session connue du serveur, sans passer par le formulaire."""
    sid = secrets.token_urlsafe(16)
    with _SESSIONS_VERROU:
        _SESSIONS[sid] = {"nom": nom, "debut": time.time(), "vu": time.time()}
    return sid


def fermer_session():
    with _SESSIONS_VERROU:
        _SESSIONS.pop(session.get("sid"), None)
    session.clear()


def jeton_avant_connexion():
    """Jeton CSRF du formulaire de connexion (session encore anonyme)."""
    if "jeton_csrf" not in session:
        session["jeton_csrf"] = secrets.token_urlsafe(32)
    return session["jeton_csrf"]


# --- Mot de passe redemandé avant les actions graves (rapport humain, H15, H16 et H19) ------
# Un poste laissé ouvert suffisait à isoler un serveur ou à exporter les adresses. L'accord
# est gardé côté SERVEUR (jamais dans le cookie), pour cette session, 5 minutes.

def confirmer_session():
    with _SESSIONS_VERROU:
        info = _SESSIONS.get(session.get("sid"))
        if info:
            info["confirmee"] = time.time()
    return bool(info)


def session_confirmee():
    with _SESSIONS_VERROU:
        info = _SESSIONS.get(session.get("sid")) or {}
        return time.time() - info.get("confirmee", 0) < CONFIRMATION_SECONDES


def exiger_confirmation(fonction):
    """Décorateur, à placer SOUS exiger_role : mot de passe retapé depuis moins de 5 minutes."""
    @wraps(fonction)
    def enveloppe(*a, **k):
        if not session_confirmee():
            return jsonify({"succes": False, "confirmation": True,
                            "message": "Retapez votre mot de passe pour continuer."}), 403
        return fonction(*a, **k)
    return enveloppe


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
