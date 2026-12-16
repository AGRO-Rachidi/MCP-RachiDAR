#!/usr/bin/env python3
"""
MCP-RachiDAR : sonde ACTIVE de confirmation (M9.1).

POURQUOI. La sonde passive a deux angles morts majeurs : le trafic chiffré sans
point de terminaison TLS (elle ne voit que la poignée de main) et le serveur
inactif (pas de trafic, rien à voir). Une sonde active comble les deux en
posant UNE question à un candidat : « es-tu un serveur MCP ? ». Elle reste un
COMPLÉMENT : elle voit l'existence, pas l'usage (qui appelle, quels outils).

CE QU'ELLE ENVOIE, ET RIEN D'AUTRE.
  1. POST server/discover (révision 2026-07-28), méthode en lecture seule ;
  2. sinon POST initialize (époque héritée), puis DELETE de la session ainsi
     créée (fermeture polie, prévue par le transport Streamable HTTP) ;
  3. sur une réponse 401/403 : lecture des métadonnées de ressource protégée
     (RFC 9728) que la spécification d'autorisation MCP impose au serveur, en
     GET, sur le même hôte uniquement.
Jamais tools/call, jamais d'argument d'outil, jamais de jeton ni de tentative
d'authentification, jamais de redirection suivie.

Critères de confirmation : ceux du client officiel (SDK Python mcp 2.3.0,
mcp/client/_probe.py) : un résultat server/discover avec supportedVersions et
capabilities, une erreur -32022 qui nomme les versions prises en charge, ou un
résultat initialize avec protocolVersion et capabilities. Le reste n'est PAS
une preuve.

Classes de sortie :
  MCP_CONFIRME  preuve positive ci-dessus ;
  MCP_PROTEGE   401/403 + en-tête Bearer, avec un document de métadonnées
                RFC 9728 (resource + authorization_servers) servi par la cible.
                Indice FORT mais non spécifique : toute API OAuth peut le servir
                (confiance « moyenne », dit dans le résultat) ;
  NON_MCP       la cible répond, sans aucune preuve MCP ;
  INJOIGNABLE   connexion refusée, délai dépassé, erreur TLS ;
  INDETERMINE   ajout honnête aux quatre classes de la feuille de route : la
                cible refuse de répondre sans dire pourquoi (401 sans métadonnées,
                421 « Invalid Host header » sans nom connu à réessayer...).

GARDE-FOUS (une sonde active est un outil à double tranchant) :
  - DÉSACTIVÉE par défaut : section sonde_active de la politique, actif: true ;
  - seules les plages déclarées (plages_autorisees) sont contactées : toute
    autre adresse est refusée AVANT d'ouvrir un socket, et le refus est noté ;
  - débit limité (intervalle minimal entre deux requêtes, global) et plafond
    de requêtes par cible ;
  - CHAQUE requête envoyée est journalisée (JSONL), sans corps de réponse ;
  - lecture des réponses plafonnée (un serveur hostile ne peut pas saturer la
    mémoire) ; URL de métadonnées suivie seulement si elle désigne la même
    cible (sinon un serveur hostile ferait de la sonde un relais, SSRF).
"""

import argparse
import http.client
import ipaddress
import json
import os
import socket
import ssl
import sys
import threading
import time
from datetime import datetime, timezone
from urllib.parse import urlsplit

import yaml

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from zeek_parser import lire_http_log  # noqa: E402  (lit aussi conn.log et ssl.log)

VERSION_MODERNE = "2026-07-28"
VERSION_HERITEE = "2025-11-25"      # dernière révision de l'époque initialize
CODE_VERSION_NON_PRISE = -32022     # mcp_types.jsonrpc.UNSUPPORTED_PROTOCOL_VERSION
LIMITE_CORPS = 64 * 1024            # octets lus au plus par réponse
CHEMINS_DEFAUT = ["/mcp"]           # chemin conventionnel des SDK officiels

# Ports qu'un candidat issu de conn.log n'a pas besoin d'être sondé : services
# connus non MCP. Liste courte et modifiable dans la politique.
PORTS_EXCLUS_DEFAUT = [22, 25, 53, 110, 143, 389, 445, 636, 3306, 5432, 6379, 7687]

META = {"io.modelcontextprotocol/protocolVersion": VERSION_MODERNE,
        "io.modelcontextprotocol/clientInfo": {"name": "mcp-rachidar-sonde-active",
                                               "version": "1.0"},
        "io.modelcontextprotocol/clientCapabilities": {}}


def _maintenant():
    return datetime.now(timezone.utc).isoformat(timespec="milliseconds")


class Refus(Exception):
    """Requête refusée par un garde-fou (jamais envoyée)."""


# --- Garde-fous ---------------------------------------------------------------

class Garde:
    """Lit la section sonde_active de la politique et fait respecter ses règles."""

    def __init__(self, conf):
        conf = conf or {}
        self.actif = conf.get("actif") is True     # vrai SEULEMENT si écrit true
        self.plages = [ipaddress.ip_network(str(p), strict=False)
                       for p in conf.get("plages_autorisees") or []]
        self.intervalle = float(conf.get("intervalle_min_secondes", 1.0))
        self.max_par_cible = int(conf.get("requetes_max_par_cible", 6))
        self.delai = float(conf.get("delai_secondes", 3.0))
        self.ports_balayage = [int(p) for p in conf.get("ports_balayage") or []]
        self.max_adresses = int(conf.get("adresses_max_balayage", 256))
        self.ports_exclus = set(int(p) for p in
                                conf.get("ports_exclus", PORTS_EXCLUS_DEFAUT))
        self.chemins = list(conf.get("chemins") or CHEMINS_DEFAUT)
        self._dernier = 0.0
        self._compte = {}

    @classmethod
    def depuis_politique(cls, chemin):
        with open(chemin, encoding="utf-8") as f:
            donnees = yaml.safe_load(f) or {}
        return cls(donnees.get("sonde_active")), donnees

    def autorise(self, ip):
        try:
            adr = ipaddress.ip_address(ip)
        except ValueError:
            return False      # un nom n'est pas accepté : on ne résout rien
        return any(adr in p for p in self.plages)

    def avant_requete(self, ip, port):
        """Vérifie tout AVANT d'ouvrir un socket, puis applique le débit."""
        if not self.actif:
            raise Refus("sonde active désactivée (politique : sonde_active.actif)")
        if not self.autorise(ip):
            raise Refus(f"{ip} hors des plages autorisées")
        cle = (ip, int(port))
        if self._compte.get(cle, 0) >= self.max_par_cible:
            raise Refus(f"plafond de {self.max_par_cible} requêtes atteint pour {ip}:{port}")
        attente = self._dernier + self.intervalle - time.monotonic()
        if attente > 0:
            time.sleep(attente)
        self._dernier = time.monotonic()
        self._compte[cle] = self._compte.get(cle, 0) + 1


class Journal:
    """Une ligne JSON par requête ENVOYÉE ou REFUSÉE (traçabilité, audit)."""

    def __init__(self, chemin):
        self.f = open(chemin, "a", encoding="utf-8") if chemin else None

    def noter(self, **champs):
        if self.f:
            self.f.write(json.dumps({"ts": _maintenant(), **champs},
                                    ensure_ascii=False) + "\n")
            self.f.flush()


# --- Transport ----------------------------------------------------------------

def _connexion(ip, port, tls, sni, delai):
    if not tls:
        return http.client.HTTPConnection(ip, port, timeout=delai)
    # Certificat NON vérifié : on cherche à IDENTIFIER des serveurs internes,
    # souvent auto-signés. Acceptable parce que la sonde n'envoie jamais de
    # secret ; un intercepteur ne pourrait que fausser la classe, pas voler.
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    conn = http.client.HTTPSConnection(ip, port, timeout=delai, context=ctx)
    if sni:
        # Connexion à l'ADRESSE (aucune résolution DNS) mais SNI au nom connu :
        # certains serveurs choisissent leur certificat ou leur service par SNI.
        def connect(c=conn):
            brut = socket.create_connection((ip, port), delai)
            c.sock = ctx.wrap_socket(brut, server_hostname=sni)
        conn.connect = connect
    return conn


def requete(garde, journal, cible, methode, chemin, corps=None, entetes=None,
            motif=""):
    """Envoie UNE requête si les garde-fous l'autorisent. Ne suit aucune
    redirection, lit au plus LIMITE_CORPS octets."""
    ip, port, tls = cible["ip"], int(cible["port"]), cible.get("tls", False)
    hote = cible.get("hote")
    e = {"Host": f"{hote}:{port}" if hote else f"{ip}:{port}",
         "User-Agent": "mcp-rachidar-sonde-active/1.0"}
    e.update(entetes or {})
    base = {"cible": f"{ip}:{port}", "tls": tls, "methode_http": methode,
            "chemin": chemin, "host_envoye": e["Host"], "motif": motif,
            "methode_mcp": (corps or {}).get("method")}
    try:
        garde.avant_requete(ip, port)
    except Refus as exc:
        journal.noter(**base, envoyee=False, refus=str(exc))
        raise
    # Heure d'ENVOI (ts, lui, est noté à la fin) : permet à un auditeur de
    # vérifier le débit réel, même quand une requête attend son délai.
    base["ts_envoi"] = _maintenant()
    conn = _connexion(ip, port, tls, hote if tls else None, garde.delai)

    def source():
        # Adresse ET port SOURCE de la connexion : les sondes passives n'écartent
        # un échange que s'il correspond à cette ligne du journal (décision du
        # superviseur, M9.1 : l'adresse seule est usurpable par empoisonnement ARP).
        try:
            a, p = conn.sock.getsockname()[:2]
            return f"{a}:{p}"
        except (AttributeError, OSError):
            return None
    src = None
    # M10 (audit, constat 11) : le délai de socket vaut pour CHAQUE lecture ; un serveur
    # qui envoie un octet de temps en temps gardait la sonde prisonnière. Au-delà du délai
    # GLOBAL, la connexion est coupée de force.
    coupe = threading.Event()

    def couper():
        coupe.set()
        try:
            conn.sock.shutdown(socket.SHUT_RDWR)
        except (AttributeError, OSError):
            pass
    minuterie = threading.Timer(garde.delai * 3, couper)
    minuterie.daemon = True
    minuterie.start()
    try:
        # Connexion ouverte AVANT la requête : le port source est noté même si
        # le serveur coupe ensuite (défaut constaté : HTTP clair vers un port
        # TLS, source perdue, requête non appariée au journal, donc alertée).
        conn.connect()
        src = source()
        donnees = json.dumps(corps).encode() if corps is not None else None
        conn.request(methode, chemin, body=donnees, headers=e)
        r = conn.getresponse()
        brut = r.read(LIMITE_CORPS)
        if coupe.is_set():                # réponse interrompue par NOUS : pas une preuve
            raise TimeoutError("délai global dépassé")
        rep = {"statut": r.status, "entetes": {k.lower(): v for k, v in r.getheaders()},
               "corps": brut}
        journal.noter(**base, envoyee=True, source=src, statut=r.status, octets_lus=len(brut))
        return rep
    except (OSError, http.client.HTTPException, ValueError) as exc:
        # ValueError : nom TLS impossible à coder (UnicodeError) ou en-tête invalide, venus
        # du trafic observé ; un seul nom piégé arrêtait toute la tournée (constat 11).
        journal.noter(**base, envoyee=True, source=src or source(), erreur=type(exc).__name__)
        return {"erreur": type(exc).__name__, "detail": str(exc)[:200]}
    finally:
        minuterie.cancel()
        conn.close()


# --- Lecture des réponses -----------------------------------------------------

def jsonrpc(rep):
    """Message JSON-RPC d'une réponse, en JSON ou en flux SSE (premier
    événement data:). None si ce n'en est pas un."""
    corps = rep.get("corps") or b""
    texte = corps.decode("utf-8", "replace")
    if "text/event-stream" in rep.get("entetes", {}).get("content-type", ""):
        lignes = [l[5:].strip() for l in texte.splitlines() if l.startswith("data:")]
        texte = lignes[0] if lignes else ""
    try:
        msg = json.loads(texte)
    except (ValueError, RecursionError):   # M10.4 : imbrication profonde, entier géant
        return None
    if isinstance(msg, dict) and msg.get("jsonrpc") == "2.0":
        return msg
    return None


def preuve_discover(msg):
    """(versions, capacites) si le message prouve un serveur 2026-07-28."""
    if not msg:
        return None
    res = msg.get("result")
    if isinstance(res, dict) and isinstance(res.get("supportedVersions"), list) \
            and isinstance(res.get("capabilities"), dict):
        return {"versions": [str(v) for v in res["supportedVersions"]],
                "capacites": sorted(res["capabilities"]), "par": "server/discover"}
    err = msg.get("error")
    if isinstance(err, dict) and err.get("code") == CODE_VERSION_NON_PRISE:
        # M10.4 : « data » vient du serveur sondé, peut-être hostile : pas forcément un objet.
        data = err.get("data")
        sup = data.get("supported") if isinstance(data, dict) else None
        if isinstance(sup, list) and sup:
            return {"versions": [str(v) for v in sup], "capacites": [],
                    "par": "erreur -32022"}
    return None


def preuve_initialize(msg):
    if not msg:
        return None
    res = msg.get("result")
    if isinstance(res, dict) and isinstance(res.get("protocolVersion"), str) \
            and isinstance(res.get("capabilities"), dict):
        info = res.get("serverInfo")
        info = info if isinstance(info, dict) else {}   # M10.4 : « serverInfo »: "piège"
        return {"versions": [res["protocolVersion"]], "capacites": sorted(res["capabilities"]),
                "par": "initialize",
                "serveur": {"nom": str(info.get("name", ""))[:100],
                            "version": str(info.get("version", ""))[:50]}}
    return None


def lire_defi(valeur):
    """Paramètres d'un en-tête WWW-Authenticate (schéma Bearer seulement)."""
    valeur = valeur or ""
    if not valeur.lower().startswith("bearer"):
        return None
    params, reste = {}, valeur[6:]
    for morceau in reste.split(","):
        if "=" in morceau:
            k, _, v = morceau.strip().partition("=")
            params[k.strip().lower()] = v.strip().strip('"')
    return params


def meme_cible(url, cible):
    """Vrai si l'URL désigne exactement la cible sondée (adresse, nom connu ou
    port) : seule condition pour la suivre. Garde contre la SSRF."""
    try:
        u = urlsplit(url)
        port = u.port or (443 if u.scheme == "https" else 80)
    except ValueError:
        return False
    hotes = {cible["ip"], (cible.get("hote") or "").lower()} - {""}
    return (u.scheme in ("http", "https") and (u.hostname or "").lower() in hotes
            and port == int(cible["port"])
            and (u.scheme == "https") == bool(cible.get("tls")))


def metadonnees_ressource(garde, journal, cible, chemin_mcp, defi):
    """Document RFC 9728, dans l'ordre de la spécification MCP (2026-07-28,
    Authorization Server Discovery) : URL du défi si elle désigne la même cible,
    sinon chemin du point MCP puis racine."""
    essais, notes = [], []
    url = (defi or {}).get("resource_metadata")
    if url:
        if meme_cible(url, cible):
            u = urlsplit(url)
            essais.append(u.path + (f"?{u.query}" if u.query else ""))
        else:
            notes.append("resource_metadata désigne un autre hôte : non suivie")
    for c in (f"/.well-known/oauth-protected-resource{chemin_mcp}",
              "/.well-known/oauth-protected-resource"):
        if c not in essais:
            essais.append(c)
    for chemin in essais:
        try:
            rep = requete(garde, journal, cible, "GET", chemin, motif="métadonnées RFC 9728")
        except Refus:
            break
        if rep.get("statut") == 200:
            try:
                doc = json.loads((rep["corps"] or b"").decode("utf-8", "replace"))
            except (ValueError, RecursionError):
                continue
            if isinstance(doc, dict) and doc.get("resource") \
                    and isinstance(doc.get("authorization_servers"), list):
                # RFC 9728 (section 3.3) : un client ne doit pas UTILISER des
                # métadonnées dont resource diffère de l'URL contactée. La sonde
                # ne s'en sert pas pour s'authentifier ; elle signale l'écart
                # (cas normal d'un sondage par adresse IP, révèle le nom interne).
                schema = "https" if cible.get("tls") else "http"
                attendu = f"{schema}://{cible.get('hote') or cible['ip']}:{cible['port']}{chemin_mcp}"
                return {"chemin": chemin, "resource": str(doc["resource"])[:300],
                        "resource_concorde": str(doc["resource"]).rstrip("/") == attendu,
                        "authorization_servers": [str(a)[:300] for a in
                                                  doc["authorization_servers"]][:10],
                        "scopes_supported": [str(s)[:100] for s in
                                             (doc["scopes_supported"] if isinstance(
                                                 doc.get("scopes_supported"), list) else [])][:20]}, notes
    return None, notes


# --- Sondage d'une cible ------------------------------------------------------

def _post_mcp(methode, version, params=None, id_=1):
    p = dict(params or {})
    if version == VERSION_MODERNE:
        p["_meta"] = META
    return {"jsonrpc": "2.0", "id": id_, "method": methode, "params": p}


def _entetes_mcp(methode, version):
    e = {"Content-Type": "application/json",
         "Accept": "application/json, text/event-stream",
         "MCP-Protocol-Version": version}
    if version == VERSION_MODERNE:
        e["Mcp-Method"] = methode
    return e


def sonder(garde, journal, cible, noms_connus=()):
    """Classe une cible (dict ip, port, tls?, hote?). Renvoie le résultat."""
    res = {"ts": _maintenant(), "source": "actif", "ip": cible["ip"],
           "port": int(cible["port"]), "tls": bool(cible.get("tls")),
           "raisons_candidat": cible.get("raisons", []), "notes": []}
    if not garde.autorise(cible["ip"]):
        journal.noter(cible=f"{cible['ip']}:{cible['port']}", envoyee=False,
                      refus="hors des plages autorisées")
        res.update(classe="REFUSE_HORS_PLAGE")
        return res
    noms = [n for n in [cible.get("hote"), *noms_connus] if n]
    essai_hotes = [cible.get("hote")] + [n for n in noms if n != cible.get("hote")]
    vu_421 = False
    # M9.6 : un chemin SANS preuve MCP ne fait plus conclure. Défaut constaté sur
    # deux serveurs tiers : la sonde essayait « / » (404 ou page web), concluait
    # NON_MCP et n'essayait jamais « /mcp », où le serveur répondait. On garde ce
    # résultat négatif et on passe au chemin suivant ; NON_MCP seulement après
    # tous les chemins déclarés (dans la limite du plafond par cible).
    non_mcp, essayes = None, []
    try:
        for chemin in garde.chemins:
            essayes.append(chemin)
            for hote in essai_hotes[:2]:      # au plus un nom de repli
                c = dict(cible, hote=hote)
                rep = requete(garde, journal, c, "POST", chemin,
                              _post_mcp("server/discover", VERSION_MODERNE),
                              _entetes_mcp("server/discover", VERSION_MODERNE),
                              motif="confirmation (lecture seule)")
                if "erreur" in rep:
                    res.update(classe="INJOIGNABLE", motif=rep["erreur"],
                               detail=rep.get("detail"))
                    return res
                if rep["statut"] == 421:
                    vu_421 = True
                    continue                  # Host refusé : essayer un nom connu
                r = _classer(garde, journal, c, chemin, rep, dict(res, notes=list(res["notes"])))
                if r["classe"] != "NON_MCP":
                    return r
                non_mcp = r                   # pas de preuve ici : chemin suivant
                break
    except Refus as exc:
        if non_mcp:
            # Plafond atteint AVANT d'avoir essayé tous les chemins : on ne peut
            # pas conclure « non MCP ».
            res.update(classe="INDETERMINE", chemins_essayes=essayes,
                       motif=f"aucune preuve sur {essayes}, plafond atteint avant "
                             f"les autres chemins ({exc})")
        else:
            res.update(classe="INDETERMINE", motif=f"garde-fou : {exc}")
        return res
    if non_mcp:
        non_mcp["chemins_essayes"] = essayes
        return non_mcp
    res.update(classe="INDETERMINE",
               motif="421 Invalid Host : protection anti-rebinding probable, "
                     "aucun nom connu accepté" if vu_421 else "aucune réponse exploitable")
    return res


def _classer(garde, journal, cible, chemin, rep, res):
    res.update(hote_utilise=cible.get("hote"), chemin=chemin, statut=rep["statut"])
    preuve = preuve_discover(jsonrpc(rep))
    if preuve:
        res.update(classe="MCP_CONFIRME", confiance="haute", epoque="2026-07-28",
                   preuve=preuve, authentification="aucune exigée")
        return res
    if rep["statut"] in (401, 403):
        return _protege(garde, journal, cible, chemin, rep, res)
    # Aucune preuve moderne : époque héritée (le client officiel fait de même).
    rep2 = requete(garde, journal, cible, "POST", chemin,
                   _post_mcp("initialize", VERSION_HERITEE, {
                       "protocolVersion": VERSION_HERITEE, "capabilities": {},
                       "clientInfo": META["io.modelcontextprotocol/clientInfo"]}),
                   _entetes_mcp("initialize", VERSION_HERITEE),
                   motif="confirmation, époque héritée")
    if "erreur" in rep2:
        res.update(classe="NON_MCP", motif=f"server/discover sans preuve ({rep['statut']}), "
                                           f"initialize : {rep2['erreur']}")
        return res
    if rep2["statut"] in (401, 403):
        return _protege(garde, journal, cible, chemin, rep2, res)
    preuve = preuve_initialize(jsonrpc(rep2))
    session = rep2["entetes"].get("mcp-session-id")
    if session:
        # Ferme la session que NOTRE initialize vient d'ouvrir (rien d'autre).
        try:
            requete(garde, journal, cible, "DELETE", chemin,
                    entetes={"Mcp-Session-Id": session[:200],
                             "MCP-Protocol-Version": VERSION_HERITEE},
                    motif="fermeture de la session de la sonde")
        except Refus:
            res["notes"].append("session de la sonde non fermée (plafond atteint)")
    if preuve:
        res.update(classe="MCP_CONFIRME", confiance="haute", epoque="héritée",
                   preuve=preuve, authentification="aucune exigée")
    else:
        res.update(classe="NON_MCP", motif=f"aucune preuve MCP (codes {rep['statut']}, "
                                           f"{rep2['statut']})")
    return res


def _protege(garde, journal, cible, chemin, rep, res):
    defi = lire_defi(rep["entetes"].get("www-authenticate"))
    doc, notes = (None, [])
    if defi is not None:
        doc, notes = metadonnees_ressource(garde, journal, cible, chemin, defi)
    res["notes"].extend(notes)
    res["defi"] = {k: v[:300] for k, v in (defi or {}).items()
                   if k in ("resource_metadata", "scope", "error")}
    if defi is not None and doc:
        res.update(classe="MCP_PROTEGE", confiance="moyenne", metadonnees=doc,
                   motif="401/403 Bearer + métadonnées RFC 9728 (exigées par la "
                         "spécification MCP, mais pas propres à MCP)")
    else:
        res.update(classe="INDETERMINE",
                   motif=f"{rep['statut']} sans défi Bearer ni métadonnées RFC 9728")
    return res


# --- Candidats ----------------------------------------------------------------

def candidats_depuis_zeek(conn_log, ssl_log=None, garde=None, duree_longue=None):
    """Extrait des candidats (ip, port) du conn.log, et du ssl.log s'il existe.
    Volontairement LARGE : c'est la sonde active qui tranche. Raisons notées.

    duree_longue : critère « flux long » (secondes), DÉSACTIVÉ par défaut depuis
    M9.4 : mesuré (docs/CLASSIFIEUR_TLS.md), il rate presque tous les flux MCP du
    labo (rappel 0 à 3 %) et retient des centaines de flux tiers par heure.
    Retiré des critères par défaut sur décision du superviseur ; la mesure reste
    publiée. Activable explicitement pour une expérience."""
    ports_exclus = garde.ports_exclus if garde else set(PORTS_EXCLUS_DEFAUT)
    noms_tls = {}
    if ssl_log and os.path.exists(ssl_log):
        for e in lire_http_log(ssl_log):
            cle = (e.get("id.resp_h"), str(e.get("id.resp_p")))
            if e.get("server_name") not in (None, "", "-"):
                noms_tls[cle] = e["server_name"]
    cands = {}
    for e in lire_http_log(conn_log):
        if e.get("proto") != "tcp":
            continue
        ip, port = e.get("id.resp_h"), str(e.get("id.resp_p"))
        if not port.isdigit() or int(port) in ports_exclus:
            continue
        if e.get("conn_state") not in ("SF", "S1", "S2", "S3", "RSTO", "RSTR"):
            continue                       # aucune connexion établie
        service = str(e.get("service") or "")
        raisons = []
        if "http" in service:
            raisons.append("service HTTP")
        if "ssl" in service:
            raisons.append("TLS sur port non standard" if port != "443" else "TLS")
        try:
            if duree_longue is not None and float(e.get("duration") or 0) >= duree_longue:
                raisons.append(f"flux long (>= {duree_longue:.0f} s, SSE possible)")
        except ValueError:
            pass
        nom = noms_tls.get((ip, port))
        if nom and "mcp" in nom.lower():
            raisons.append(f"nom TLS évocateur ({nom})")
        if service in ("", "-") and not raisons:
            raisons.append("service TCP non identifié")
        if not raisons or raisons == ["TLS"]:
            continue                       # HTTPS standard sans autre indice
        c = cands.setdefault((ip, port), {"ip": ip, "port": int(port),
                                          "tls": "ssl" in service, "hote": nom,
                                          "raisons": []})
        c["raisons"] = sorted(set(c["raisons"]) | set(raisons))
    return list(cands.values())


def candidats_depuis_alertes(chemin):
    """Serveurs déjà signalés par une sonde passive (alertes JSONL)."""
    cands = {}
    with open(chemin, encoding="utf-8") as f:
        for ligne in f:
            try:
                a = json.loads(ligne)
            except ValueError:
                continue
            ip, port = a.get("serveur_ip"), a.get("serveur_port")
            if ip and str(port).isdigit():
                c = cands.setdefault((ip, int(port)), {"ip": ip, "port": int(port),
                                                       "tls": False, "raisons": []})
                c["raisons"] = sorted(set(c["raisons"]) | {f"alerte passive {a.get('type')}"})
    return list(cands.values())


def candidats_balayage(garde):
    """Toutes les adresses des plages autorisées x ports_balayage, plafonnées."""
    cands, nb_adresses = [], 0
    for plage in garde.plages:
        for adr in (plage.hosts() if plage.num_addresses > 2 else plage):
            if nb_adresses >= garde.max_adresses:
                return cands               # plafond : un balayage reste borné
            nb_adresses += 1
            for port in garde.ports_balayage:
                cands.append({"ip": str(adr), "port": port, "tls": False,
                              "tls_inconnu": True, "raisons": ["balayage périodique"]})
    return cands


def noms_politique(donnees, port):
    """Noms DNS déclarés dans la politique pour ce port (repli si 421)."""
    noms = []
    for s in donnees.get("serveurs") or []:
        if s.get("port") is not None and int(s["port"]) == int(port):
            noms.extend(str(n) for n in s.get("noms_dns") or [])
    return noms


def executer(garde, journal, donnees, cibles, sortie=None):
    resultats = []
    for c in cibles:
        try:
            r = _executer_cible(garde, journal, donnees, c)
        except Exception as exc:              # noqa: BLE001 (une cible ne prive pas les autres)
            r = {"ts": _maintenant(), "source": "actif", "ip": c.get("ip"), "port": c.get("port"),
                 "tls": bool(c.get("tls")), "raisons_candidat": c.get("raisons", []), "notes": [],
                 "classe": "INDETERMINE", "motif": f"erreur de la sonde : {type(exc).__name__}"}
        resultats.append(r)
        if sortie:
            with open(sortie, "a", encoding="utf-8") as f:
                f.write(json.dumps(r, ensure_ascii=False) + "\n")
    return resultats


def _executer_cible(garde, journal, donnees, c):
    """Sonde UNE cible, en HTTP puis, si le schéma est inconnu, en HTTPS."""
    tls_inconnu = "tls" not in c or c.get("tls_inconnu")
    r = sonder(garde, journal, c, noms_politique(donnees, c["port"]))
    # Schéma inconnu (balayage) : si HTTP échoue, un seul essai en HTTPS.
    if tls_inconnu and r["classe"] in ("INJOIGNABLE", "NON_MCP", "INDETERMINE") \
            and r.get("motif") not in ("ConnectionRefusedError", "timeout", "TimeoutError"):
        r2 = sonder(garde, journal, dict(c, tls=True), noms_politique(donnees, c["port"]))
        if r2["classe"] not in ("INJOIGNABLE",):
            r = r2
    return r


def _cible_cli(texte):
    """ip:port, https://ip:port ou http://ip:port (adresse IP uniquement)."""
    tls = None
    if "://" in texte:
        schema, texte = texte.split("://", 1)
        tls = schema == "https"
    ip, _, port = texte.rpartition(":")
    c = {"ip": ip, "port": int(port), "raisons": ["désignée par l'opérateur"]}
    if tls is None:
        c["tls_inconnu"] = True
        c["tls"] = False
    else:
        c["tls"] = tls
    return c


def main():
    os.umask(0o077)      # fichiers produits lisibles par leur seul propriétaire (L18)
    ap = argparse.ArgumentParser(description="Sonde active de confirmation MCP "
                                             "(lecture seule, désactivée par défaut)")
    ap.add_argument("-p", "--politique", required=True,
                    help="politique YAML (section sonde_active obligatoire)")
    ap.add_argument("--cible", action="append", default=[],
                    help="ip:port, http://ip:port ou https://ip:port (répétable)")
    ap.add_argument("--conn-log", help="conn.log Zeek : candidats passifs")
    ap.add_argument("--ssl-log", help="ssl.log Zeek (noms TLS, optionnel)")
    ap.add_argument("--alertes", help="alertes JSONL d'une sonde passive")
    ap.add_argument("--balayage", action="store_true",
                    help="sonder les plages autorisées x ports_balayage")
    ap.add_argument("--periode", type=float, default=0,
                    help="avec --balayage : répéter toutes les N secondes")
    ap.add_argument("-o", "--sortie", help="résultats JSONL")
    ap.add_argument("-j", "--journal", required=True,
                    help="journal JSONL de CHAQUE requête envoyée ou refusée")
    args = ap.parse_args()

    garde, donnees = Garde.depuis_politique(args.politique)
    if not garde.actif:
        print("Sonde active DÉSACTIVÉE par la politique (sonde_active.actif). "
              "Rien n'est envoyé.", file=sys.stderr)
        return 2
    journal = Journal(args.journal)
    while True:
        cibles = [_cible_cli(t) for t in args.cible]
        if args.conn_log:
            cibles += candidats_depuis_zeek(args.conn_log, args.ssl_log, garde)
        if args.alertes:
            cibles += candidats_depuis_alertes(args.alertes)
        if args.balayage:
            cibles += candidats_balayage(garde)
        vus, uniques = set(), []
        for c in cibles:
            if (c["ip"], int(c["port"])) not in vus:
                vus.add((c["ip"], int(c["port"])))
                uniques.append(c)
        for r in executer(garde, journal, donnees, uniques, args.sortie):
            print(f"{r['ip']}:{r['port']:<6} {r['classe']:18} "
                  f"{r.get('motif') or r.get('preuve', {}).get('par', '')}")
        if not (args.balayage and args.periode > 0):
            return 0
        garde._compte.clear()              # nouveau cycle : plafond par cible remis à zéro
        time.sleep(args.periode)


if __name__ == "__main__":
    sys.exit(main())
