#!/usr/bin/env python3
"""
MCP-RachiDAR, Briques communes d'analyse MCP.

Pourquoi ce module existe : les constantes et les fonctions de parsing et de
détection étaient auparavant recopiées à l'identique dans plusieurs scripts
(mcp_fingerprint v1/v2/v3). Cette duplication était une source de divergence
(corriger une règle dans un fichier sans la corriger dans les autres). On
rassemble ici la SEULE définition de ces briques, importée par :
  - analyzer/mcp_fingerprint.py (analyse d'un PCAP),
  - analyzer/zeek_parser.py (analyse de logs Zeek),
  - tests/ (validation fonctionnelle et non-régression).

Aucune dépendance à scapy ici : ces fonctions travaillent sur des chaînes et
des dictionnaires. La lecture du réseau (scapy) reste dans mcp_fingerprint.py.
"""

import bisect
import unicodedata
import zlib
import json
import os
import codecs
import ipaddress
import re
import sys


# ---------------------------------------------------------------------------
# Constantes de protocole
# ---------------------------------------------------------------------------

# Méthodes JSON-RPC définies par la spécification MCP (Model Context Protocol).
# Les deux époques sont couvertes : "héritée" (2025-11-25 et avant, poignée de
# main initialize) et "moderne" (2026-07-28, sans état, server/discover et
# subscriptions/listen). Voir docs/REFERENCES.md.
MCP_METHODS = {
    # communes aux deux époques
    "tools/list", "tools/call", "resources/list", "resources/read",
    "resources/templates/list", "prompts/list", "prompts/get",
    "completion/complete", "ping",
    # époque héritée uniquement
    "initialize", "notifications/initialized",
    # époque moderne uniquement
    "server/discover", "subscriptions/listen",
}


def est_requete_mcp(rpc):
    """Vrai si la requête JSON-RPC est bien du MCP (pas seulement du JSON-RPC
    qui PARTAGE une méthode avec MCP).

    Garde-fou contre les protocoles confusables (M6.3) : `initialize` est aussi
    la méthode d'ouverture de LSP (Language Server Protocol). Un `initialize`
    MCP porte TOUJOURS `params.protocolVersion` (une date de révision) ; un
    `initialize` LSP, non (il a `processId` / `rootUri`). On n'accepte donc un
    `initialize` comme MCP que s'il porte cette version. Les autres méthodes de
    MCP_METHODS sont propres à MCP (A2A, par ex., utilise message/send,
    tasks/get, hors de cette liste)."""
    if not isinstance(rpc, dict):
        return False
    methode = rpc.get("method", "")
    if not isinstance(methode, str) or methode not in MCP_METHODS:   # M10.4 (F10)
        return False
    if methode == "initialize":
        params = rpc.get("params") or {}
        return isinstance(params, dict) and bool(params.get("protocolVersion"))
    return True

# Première révision "moderne" (métadonnées par requête, sans état). Les dates
# de révision sont au format AAAA-MM-JJ : l'ordre alphabétique est l'ordre
# chronologique, d'où des comparaisons de chaînes simples et sûres.
VERSION_MODERNE_MIN = "2026-07-28"

# Clé du _meta qui porte la version dans le corps (révision 2026-07-28).
META_VERSION = "io.modelcontextprotocol/protocolVersion"

# Méthodes pour lesquelles l'en-tête Mcp-Name est obligatoire, et le champ du
# corps qu'il recopie (spécification 2026-07-28, "Standard Request Headers").
METHODES_AVEC_NOM = {"tools/call": "name", "prompts/get": "name",
                     "resources/read": "uri"}

# En-têtes HTTP qui portent une authentification. Leur absence sur une requête
# MCP est le signal de la classe "absence d'authentification".
AUTH_HEADERS = {"authorization", "x-api-key", "x-auth-token", "x-mcp-token"}


# ---------------------------------------------------------------------------
# Écriture JSON Lines (alertes et graphe)
# ---------------------------------------------------------------------------

def ecrire_jsonl(objet, chemin_fichier):
    """Écrit un objet sur une ligne JSON. Sans chemin, ne fait rien."""
    if not chemin_fichier:
        return
    try:
        # Créé lisible par son seul propriétaire (audit, constat 14) : ces journaux disent
        # qui appelle quoi. Un agent SIEM, qui tourne en root, les lit quand même.
        with open(chemin_fichier, "a", encoding="utf-8",
                  opener=lambda c, d: os.open(c, d, 0o600)) as f:
            f.write(json.dumps(objet, ensure_ascii=False) + "\n")
    except Exception as e:
        print(f"[AVERTISSEMENT] Écriture impossible dans {chemin_fichier} : {e}",
              file=sys.stderr)


# ---------------------------------------------------------------------------
# Extraction du contenu réseau (scapy fournit le paquet, pas ce module)
# ---------------------------------------------------------------------------

def extraire_payload(paquet):
    """Renvoie la charge utile texte d'un paquet scapy, ou "" si absente.

    haslayer/getlayer acceptent le nom de couche en chaîne : on évite ainsi
    d'importer le symbole Raw de scapy dans ce module sans dépendance réseau.
    """
    if paquet.haslayer("Raw"):
        try:
            return paquet.getlayer("Raw").load.decode("utf-8", errors="ignore")
        except Exception:
            return ""
    return ""


def parser_requete_http(payload):
    """Parse une REQUÊTE HTTP (GET/POST...). None si c'est une réponse/autre.

    Retourne {methode_http, chemin, en_tetes (minuscules), corps}.
    """
    lignes = payload.split("\r\n")
    if not lignes:
        return None
    premiere = lignes[0].strip()
    parties = premiere.split(" ")
    if len(parties) < 3 or not parties[2].startswith("HTTP/"):
        return None
    if parties[0].startswith("HTTP/"):
        return None
    en_tetes, debut_corps = {}, 0
    for i, ligne in enumerate(lignes[1:], start=1):
        if ligne == "":
            debut_corps = i + 1
            break
        if ":" in ligne:
            cle, _, valeur = ligne.partition(":")
            en_tetes[cle.strip().lower()] = valeur.strip()
    corps = "\r\n".join(lignes[debut_corps:]) if debut_corps else ""
    return {"methode_http": parties[0], "chemin": parties[1],
            "en_tetes": en_tetes, "corps": corps}


def parser_reponse_http(payload):
    """Parse une RÉPONSE HTTP (commence par "HTTP/..."). Renvoie {corps}.

    Nécessaire pour lire le corps d'une réponse à tools/list, qui contient la
    liste des outils (jamais présente dans la requête, seulement la réponse).
    """
    lignes = payload.split("\r\n")
    if not lignes:
        return None
    premiere = lignes[0].strip()
    if not premiere.startswith("HTTP/"):
        return None
    debut_corps = 0
    for i, ligne in enumerate(lignes[1:], start=1):
        if ligne == "":
            debut_corps = i + 1
            break
    corps = "\r\n".join(lignes[debut_corps:]) if debut_corps else ""
    return {"corps": corps}


def _entier(chiffres):
    """Entier JSON : converti s'il est raisonnable, GARDÉ EN TEXTE sinon.

    M10.4 : au-delà de 4 300 chiffres, Python refuse la conversion (ValueError).
    Refuser tout le message permettait de cacher une requête MCP derrière un « id »
    géant (le serveur, lui, peut l'accepter) ; on garde le message, l'entier en texte.
    """
    return int(chiffres) if len(chiffres) <= 4000 else chiffres


def _decoder(texte):
    """(valeur, None) si le JSON est lisible ; (None, raison) sinon, sans lever.

    raison = "profondeur" (imbrication trop profonde pour Python : RecursionError)
    ou "illisible" (tout le reste ; JSONDecodeError est une ValueError)."""
    try:
        return json.loads(texte, parse_int=_entier), None
    except RecursionError:
        return None, "profondeur"
    except ValueError:
        return None, "illisible"


def charger_json(texte):
    """json.loads qui ne lève JAMAIS : None si le texte est illisible.

    M10.4 (fuzzing) : json.loads ne lève pas que JSONDecodeError. Un JSON imbriqué
    très profondément (« [[[[... » sur 50 000 niveaux) lève RecursionError, un entier
    de plus de 4 300 chiffres lève ValueError (limite de Python). Un seul paquet ainsi
    piégé arrêtait l'analyse de toute la capture : déni de service par le trafic.
    """
    return _decoder(texte)[0]


_JSONRPC_TEXTE = re.compile(r'"jsonrpc"\s*:\s*"2\.0"')
_METHODE_TEXTE = re.compile(r'"method"\s*:\s*"((?:[^"\\]|\\.){1,200})"')


def _rpc_partiel(texte):
    """Lecture de SECOURS d'un JSON trop profond pour Python (M10.4).

    Sans elle, « {"jsonrpc":"2.0","method":"tools/list","params":[[[[...]]]]} »
    cachait l'appel à la sonde PCAP alors qu'un serveur peut l'accepter. On relève
    au niveau du TEXTE la marque JSON-RPC 2.0 et la PREMIÈRE « method », comme le
    fait déjà le paquet Zeek. Réservée au cas « profondeur » : un corps simplement
    tronqué garde son comportement d'avant (non-régression du corpus).
    """
    debut = texte[:8192]
    m = _METHODE_TEXTE.search(debut)
    if not (_JSONRPC_TEXTE.search(debut) and m):
        return None
    methode = charger_json('"' + m.group(1) + '"')
    if not isinstance(methode, str):
        return None
    return {"jsonrpc": "2.0", "method": methode, "lecture_partielle": True}


def _membre_json_rpc(d):
    """Objet JSON-RPC 2.0 recevable : marque 2.0 et, s'il y a une méthode, un TEXTE.

    M10.4 (F10, campagne de fuzzing) : « "method": {} » faisait planter la règle de
    désynchronisation (TypeError : objet non hachable). La spécification JSON-RPC 2.0
    impose une méthode en texte ; un serveur rejette ce message (-32600), la sonde
    l'écarte donc comme « pas du JSON-RPC », sans planter."""
    return (isinstance(d, dict) and d.get("jsonrpc") == "2.0"
            and isinstance(d.get("method", ""), str))


def _texte_borne(valeur, maxi=200):
    """Texte d'au plus `maxi` caractères, quel que soit le type reçu (M10, audit).

    Pentest (L15) : les caractères de contrôle (Cc) et de mise en forme invisibles (Cf :
    inversion du sens de lecture, espaces de largeur nulle) sont rendus VISIBLES (<U+202E>).
    Les retirer en silence ferait passer « ec<invisible>ho » pour « echo »."""
    t = valeur[:maxi] if isinstance(valeur, str) else str(valeur)[:maxi]
    if t.isascii() and t.isprintable():
        return t                                        # cas courant, sans coût
    return "".join(f"<U+{ord(c):04X}>" if unicodedata.category(c) in ("Cc", "Cf", "Cs") else c
                   for c in t)[:maxi]


def _identite_bornee(info):
    """clientInfo dont le nom et la version sont bornés (L15 : un nom de 150 000 caractères
    était recopié deux fois par requête dans le journal)."""
    if not isinstance(info, dict):
        return {}
    info = dict(info)
    for cle, maxi in (("name", 200), ("version", 100)):
        if cle in info and info[cle] is not None:
            info[cle] = _texte_borne(info[cle], maxi)
    return info


def normaliser_rpc(rpc):
    """Copie d'un message JSON-RPC dont chaque champ LU par les règles a le type attendu.

    Pourquoi (audit du 2026-12-10, constats 1 et 9) : un message JSON valide peut porter
    `params` en liste, `clientInfo` en texte, un nom d'outil en liste ou `tools` rempli de
    nombres. Le code suppose des objets et des textes : sans cette normalisation, un seul
    paquet faisait planter l'analyse, ou écrivait dans le journal du graphe une valeur qui
    faisait ensuite planter les constats, le flux SIEM et le tableau de bord.
    Règle : un objet attendu qui n'en est pas un devient un objet vide ; un nom devient un
    texte borné ; une liste d'outils ne garde que les objets. Rien n'est inventé.
    """
    if not isinstance(rpc, dict):
        return rpc
    rpc = dict(rpc)
    if "params" in rpc:
        params = rpc["params"] if isinstance(rpc["params"], dict) else {}
        params = dict(params)
        if "_meta" in params:
            meta = params["_meta"] if isinstance(params["_meta"], dict) else {}
            meta = dict(meta)
            cle_ci = "io.modelcontextprotocol/clientInfo"
            if cle_ci in meta:
                meta[cle_ci] = _identite_bornee(meta[cle_ci])
            params["_meta"] = meta
        if "clientInfo" in params:
            params["clientInfo"] = _identite_bornee(params["clientInfo"])
        if "name" in params:
            params["name"] = _texte_borne(params["name"])
        if "arguments" in params and not isinstance(params["arguments"], dict):
            params["arguments"] = {}
        rpc["params"] = params
    if "result" in rpc and isinstance(rpc["result"], dict):
        resultat = dict(rpc["result"])
        if "tools" in resultat:
            outils = resultat["tools"] if isinstance(resultat["tools"], list) else []
            resultat["tools"] = [
                {**o, "name": _texte_borne(o.get("name", "sans-nom")),
                 "description": _texte_borne(o.get("description", ""), 500)}
                for o in outils if isinstance(o, dict)]
        if "serverInfo" in resultat and not isinstance(resultat["serverInfo"], dict):
            resultat["serverInfo"] = {}
        rpc["result"] = resultat
    return rpc


def extraire_json_rpc(corps):
    """Renvoie le dict JSON-RPC 2.0 complet, en JSON pur ou en flux SSE.

    Gère aussi un LOT JSON-RPC (tableau), technique d'évasion mesurée en M7.4 :
    un attaquant peut noyer la requête MCP dans un tableau, éventuellement
    derrière une requête bénigne. On retient alors la PREMIÈRE requête MCP du
    lot (choix insensible à l'ordre, qui défait l'astuce « bénin en premier ») ;
    à défaut, le premier membre JSON-RPC 2.0.
    """
    if not corps:
        return None
    data, raison = _decoder(corps)
    if raison == "profondeur":
        return _rpc_partiel(corps)
    if isinstance(data, list):
        membres = [d for d in data if _membre_json_rpc(d)]
        mcp = [d for d in membres if est_requete_mcp(d)]
        # Dans un lot, on retient la requête MCP la PLUS pertinente pour la
        # sécurité (celle qui déclenche l'inventaire ou l'appel d'outil), pour
        # que l'astuce « méthode anodine comme ping en premier » ne masque pas
        # tools/list. À défaut, la première requête MCP ; sinon le premier
        # membre JSON-RPC.
        notables = [d for d in mcp
                    if d.get("method") in ("tools/list", "tools/call")]
        if notables:
            return notables[0]
        if mcp:
            return mcp[0]
        if membres:
            return membres[0]
    elif _membre_json_rpc(data):
        return data
    for ligne in corps.split("\n"):
        ligne = ligne.strip()
        if ligne.startswith("data:"):
            data, raison = _decoder(ligne[5:].strip())
            if raison == "profondeur":
                data = _rpc_partiel(ligne[5:])
            if _membre_json_rpc(data):
                return data
    return None


def extraire_tous_json_rpc(corps):
    """TOUS les messages JSON-RPC 2.0 d'un corps : objet seul, lot (tableau) ou flux SSE.

    Pentest du 2026-12-15 (L5) : ne retenir qu'UN membre d'un lot laissait passer les
    autres. « [appel anodin, appel interdit] » montrait l'appel anodin, alors que le serveur
    (SDK TypeScript 1.23.0, vérifié) exécutait les deux. Chaque membre est donc une requête.
    """
    if not corps:
        return []
    data, raison = _decoder(corps)
    if raison == "profondeur":
        partiel = _rpc_partiel(corps)
        return [partiel] if partiel else []
    if isinstance(data, list):
        return [d for d in data if _membre_json_rpc(d)]
    if _membre_json_rpc(data):
        return [data]
    membres = []
    for ligne in corps.split("\n"):
        ligne = ligne.strip()
        if not ligne.startswith("data:"):
            continue
        data, raison = _decoder(ligne[5:].strip())
        if raison == "profondeur":
            data = _rpc_partiel(ligne[5:])
        membres += [d for d in (data if isinstance(data, list) else [data])
                    if _membre_json_rpc(d)]
    return membres


# ---------------------------------------------------------------------------
# Règles de détection (source unique de vérité)
# ---------------------------------------------------------------------------

def verifier_auth_absente(en_tetes):
    """(auth_absente: bool, en_tetes_auth_presents: list)."""
    presents = [h for h in AUTH_HEADERS if h in en_tetes]
    return len(presents) == 0, presents


def _est_adresse_ip(nom):
    import ipaddress
    try:
        ipaddress.ip_address(nom.strip("[]"))
        return True
    except ValueError:
        return False


def _nom_hote(host):
    """Nom sans le port, y compris pour une IPv6 entre crochets."""
    host = host if isinstance(host, str) else ""      # M10.4 : valeur d'un autre type
    if host.startswith("["):
        return host[1:host.find("]")] if "]" in host else host
    return host.split(":")[0]


def motif_rebinding(nom_hote):
    """Pourquoi un Host est jugé incohérent (aide à l'analyste, M4.2).

    - host_ip_differente : le Host est une ADRESSE IP qui n'est pas celle du
      serveur contacté (signal fort : aucun nom DNS en jeu) ;
    - nom_non_declare : le Host est un NOM absent de la liste légitime ; c'est
      le motif typique du rebinding, mais aussi celui d'un nom interne
      légitime que la politique n'a pas déclaré (faux positif possible).
    """
    return "host_ip_differente" if _est_adresse_ip(nom_hote) else "nom_non_declare"


def verifier_incoherence_host(en_tetes, ip_destination, hotes_declares=None,
                              domaines_internes=None, noms_courts_internes=False):
    """(incoherent: bool, nom_hote). Host absent -> pas d'incohérence.

    hotes_declares : noms légitimes supplémentaires (par exemple
    "mcp.usine.local"), issus de la politique déclarative. Sans eux, tout nom
    DNS interne légitime serait pris pour un rebinding : c'est le faux positif
    observé sur la capture réelle (tests/fixtures/README.md, scénario L08).
    """
    host = en_tetes.get("host", "")
    # M10.4 (F11, campagne du 2026-12-09) : un Host ou une adresse d'un autre type
    # (booléen dans un journal altéré) faisait planter la règle : seuls les textes
    # comptent.
    if not isinstance(host, str) or not host:
        return False, ""
    nom_hote = _nom_hote(host)
    hotes_legit = {"localhost", "127.0.0.1", "::1", ip_destination}
    if hotes_declares:
        hotes_legit |= set(hotes_declares)
    if nom_hote.lower() in {h.lower() for h in hotes_legit if isinstance(h, str)}:
        return False, nom_hote
    if not _est_adresse_ip(nom_hote):
        # Domaines internes déclarés par la politique (suffixes, sans liste
        # en dur dans le code) : "mcp.usine.local" est couvert par ".usine.local".
        for d in domaines_internes or ():
            d = d.lower().lstrip(".")
            if nom_hote.lower() == d or nom_hote.lower().endswith("." + d):
                return False, nom_hote
        # Nom court sans point (option de politique) : un rebinding DNS exige
        # que le navigateur de la victime résolve un domaine PUBLIC contrôlé
        # par l'attaquant ; un nom sans point ne se résout que par les
        # domaines de recherche locaux. Désactivé par défaut (prudence).
        if noms_courts_internes and "." not in nom_hote:
            return False, nom_hote
    return True, nom_hote


def evaluer_requete(en_tetes, methode, ip_destination, hotes_declares=None,
                    domaines_internes=None, noms_courts_internes=False):
    """Source unique de vérité des règles de détection côté requête.

    Le chemin PCAP (mcp_fingerprint.py), le parser Zeek (zeek_parser.py) et la
    suite de tests appellent cette même fonction : aucune divergence possible
    entre la logique exécutée et celle qui est vérifiée.

    types_alertes : liste des classes levées (vide = sain selon les règles).
    """
    auth_absente, entetes_auth = verifier_auth_absente(en_tetes)
    incoherent, host_declare = verifier_incoherence_host(
        en_tetes, ip_destination, hotes_declares, domaines_internes,
        noms_courts_internes)

    types_alertes = []
    if auth_absente:
        types_alertes.append("AUTH_ABSENTE")
    if incoherent:
        types_alertes.append("REBINDING_DNS")
    if methode == "tools/list" and auth_absente:
        types_alertes.append("INVENTAIRE_OUTILS_EXPOSE")

    return {
        "auth_absente": auth_absente,
        "entetes_auth_presents": entetes_auth,
        "incoherent_host": incoherent,
        "host_declare": host_declare,
        "motif_rebinding": motif_rebinding(host_declare) if incoherent else None,
        "types_alertes": types_alertes,
    }


def identifiant_agent(client_info, ip_source):
    """Identifiant lisible d'un agent depuis clientInfo, sinon repli sur l'IP.

    Le type est vérifié ICI aussi (F15) : les sondes passent par normaliser_rpc, mais
    cette fonction ne doit pas dépendre de la prudence de celui qui l'appelle.
    """
    if isinstance(client_info, dict) and client_info.get("name"):
        nom = client_info["name"]
        version = client_info.get("version", "inconnue")
        return f"{nom}@{version}"
    return f"agent-non-identifie@{ip_source}"


# ---------------------------------------------------------------------------
# Version du protocole (deux époques) et désynchronisation en-tête / corps
# ---------------------------------------------------------------------------

def detecter_version_protocole(en_tetes, rpc):
    """Renvoie {"protocole_version", "epoque"} d'une requête MCP.

    Ordre des indices, du plus fiable au moins fiable :
      1. le _meta du corps (révision 2026-07-28 : le corps fait foi) ;
      2. l'en-tête MCP-Protocol-Version (2025-06-18 et après) ;
      3. params.protocolVersion d'un initialize (époque héritée) ;
      4. un en-tête Mcp-Method seul trahit l'époque moderne sans la version.
    "epoque" vaut "moderne", "heritee" ou "inconnue".
    """
    rpc = rpc or {}
    params = rpc.get("params") or {}
    meta = params.get("_meta") or {} if isinstance(params, dict) else {}
    version = meta.get(META_VERSION) if isinstance(meta, dict) else None
    if not version:
        version = en_tetes.get("mcp-protocol-version", "")
    if not version and rpc.get("method") == "initialize":
        version = params.get("protocolVersion", "")
    if version:
        epoque = "moderne" if version >= VERSION_MODERNE_MIN else "heritee"
        return {"protocole_version": version, "epoque": epoque}
    if "mcp-method" in en_tetes or rpc.get("method") in ("server/discover",
                                                          "subscriptions/listen"):
        return {"protocole_version": "", "epoque": "moderne"}
    if rpc.get("method") in ("initialize", "notifications/initialized"):
        return {"protocole_version": "", "epoque": "heritee"}
    return {"protocole_version": "", "epoque": "inconnue"}


def decoder_valeur_entete(valeur):
    """Décode le format sentinelle =?base64?...?= de la spécification.

    Le serveur DOIT décoder avant de comparer au corps ; la sonde fait de
    même, sinon un nom d'outil non ASCII serait faussement vu comme désaccord.
    """
    import base64
    if valeur.startswith("=?base64?") and valeur.endswith("?="):
        try:
            return base64.b64decode(valeur[9:-2]).decode("utf-8")
        except Exception:
            return valeur
    return valeur


def verifier_desync(en_tetes, rpc):
    """Compare Mcp-Method et Mcp-Name au corps JSON-RPC.

    Renvoie la liste des désaccords, chacun {"entete", "valeur_entete",
    "valeur_corps"}. Liste vide = cohérent (ou en-têtes absents : l'absence
    d'un en-tête requis est une autre non-conformité, non traitée ici).

    Pourquoi c'est grave : une passerelle route et filtre sur l'en-tête, le
    serveur exécute le corps (docs/DESYNC.md).
    """
    rpc = rpc if isinstance(rpc, dict) else {}
    desaccords = []
    methode_corps = rpc.get("method", "")
    methode_corps = methode_corps if isinstance(methode_corps, str) else ""   # M10.4 (F10)
    if "mcp-method" in en_tetes and en_tetes["mcp-method"] != methode_corps:
        desaccords.append({"entete": "Mcp-Method",
                           "valeur_entete": en_tetes["mcp-method"],
                           "valeur_corps": methode_corps})
    champ = METHODES_AVEC_NOM.get(methode_corps)
    if champ and "mcp-name" in en_tetes:
        params = rpc.get("params") or {}
        nom_corps = params.get(champ, "") if isinstance(params, dict) else ""
        nom_entete = decoder_valeur_entete(en_tetes["mcp-name"])
        if nom_entete != nom_corps:
            desaccords.append({"entete": "Mcp-Name",
                               "valeur_entete": nom_entete,
                               "valeur_corps": nom_corps})
    # Version : l'en-tête MCP-Protocol-Version contre le _meta du corps.
    # La section Server Validation de la révision 2026-07-28 impose de rejeter
    # TOUTE valeur d'en-tête qui contredit le corps, sans se limiter à
    # Mcp-Method / Mcp-Name. On ne compare que si les DEUX sont présents : une
    # absence n'est pas une contradiction (cf. docs/DESYNC.md). Défaut mis au
    # jour par le test à l'aveugle M5.1 (scénario S09).
    version_entete = en_tetes.get("mcp-protocol-version")
    params = rpc.get("params") or {}
    meta = params.get("_meta") or {} if isinstance(params, dict) else {}
    version_corps = meta.get(META_VERSION) if isinstance(meta, dict) else None
    if version_entete and version_corps and version_entete != version_corps:
        desaccords.append({"entete": "MCP-Protocol-Version",
                           "valeur_entete": version_entete,
                           "valeur_corps": version_corps})
    return desaccords


# ---------------------------------------------------------------------------
# Résultat de la requête et sévérité (M4.1)
# ---------------------------------------------------------------------------
#
# Pourquoi : une tentative bloquée et une attaque réussie ne méritent pas la
# même urgence. Sur la capture réelle, un Host usurpé obtenait 200 de la
# cible vulnérable et 403 du témoin, avec la même alerte. Chaque alerte porte
# désormais le résultat observé dans la réponse du MÊME flux TCP.

# M5.4 : quatre résultats au lieu de deux. REJETE est scindé en REFUS_AUTH
# (401/403 : le serveur exige une authentification ou une origine valide) et
# ERREUR (autres 4xx/5xx, ou erreur JSON-RPC dans une réponse 2xx : le serveur
# a TRAITÉ la requête mais a échoué, sans la refuser pour authentification).
# Cela rend lisible le 404 « session absente » de l'Inspector vulnérable (il a
# traité sans exiger d'auth : ERREUR, pas REFUS_AUTH).
ACCEPTE, REFUS_AUTH, ERREUR, INCONNU = "ACCEPTE", "REFUS_AUTH", "ERREUR", "INCONNU"
RESULTATS = (ACCEPTE, REFUS_AUTH, ERREUR, INCONNU)

# Sévérité par type d'alerte et par résultat (docs/SEVERITE.md). Principe :
# - ACCEPTE : gravité pleine (l'action dangereuse a abouti).
# - REFUS_AUTH : pour les règles d'authentification, c'est la preuve d'un
#   comportement SAIN (le serveur exige l'auth) -> BASSE ; pour une attaque,
#   une tentative bloquée par l'auth -> MOYENNE.
# - ERREUR : le serveur a traité sans refuser pour auth. Pour AUTH/INVENTAIRE,
#   c'est préoccupant (il n'exige pas d'auth) -> HAUTE ; pour une attaque, la
#   tentative a été rejetée autrement (ex. 400 HeaderMismatch) -> MOYENNE.
# - INCONNU : pas de réponse vue -> prudence (proche d'ACCEPTE).
SEVERITES = {
    #                               ACCEPTE     REFUS_AUTH  ERREUR     INCONNU
    "AUTH_ABSENTE":             ("CRITIQUE",  "BASSE",   "HAUTE",   "HAUTE"),
    "INVENTAIRE_OUTILS_EXPOSE": ("CRITIQUE",  "BASSE",   "HAUTE",   "HAUTE"),
    "REBINDING_DNS":            ("HAUTE",     "MOYENNE", "MOYENNE", "HAUTE"),
    "DESYNC_EN_TETE_CORPS":     ("HAUTE",     "MOYENNE", "MOYENNE", "HAUTE"),
    "OUTIL_NON_AUTORISE":       ("HAUTE",     "MOYENNE", "MOYENNE", "HAUTE"),
    "VERSION_PROTOCOLE_OBSOLETE": ("MOYENNE", "BASSE",   "BASSE",   "MOYENNE"),
    "SERVEUR_NON_DECLARE":      ("HAUTE",     "MOYENNE", "MOYENNE", "HAUTE"),
    "FREQUENCE_ANORMALE":       ("MOYENNE",   "BASSE",   "BASSE",   "MOYENNE"),
}


def resultat_reponse(code_http, erreur_json_rpc=False):
    """Classe la réponse (M5.4) :
    ACCEPTE (2xx sans erreur JSON-RPC), REFUS_AUTH (401 ou 403),
    ERREUR (autres 4xx/5xx, ou erreur JSON-RPC dans une 2xx), INCONNU (pas de
    réponse observée)."""
    try:
        code = int(code_http)
    except (TypeError, ValueError):
        return INCONNU
    if code in (401, 403):
        return REFUS_AUTH
    if 200 <= code < 300 and not erreur_json_rpc:
        return ACCEPTE
    return ERREUR


def severite_selon_resultat(type_alerte, resultat, defaut="MOYENNE"):
    """Sévérité d'une alerte selon son type et le résultat de la requête."""
    ligne = SEVERITES.get(type_alerte)
    if ligne is None:
        return defaut
    return ligne[RESULTATS.index(resultat)]


def resultat_serveur(resultats_flux):
    """Résultat agrégé d'un serveur (alertes de niveau serveur) : ACCEPTE si
    au moins une requête a été acceptée (le serveur sert réellement), sinon le
    « moins bon » résultat observé (ERREUR avant REFUS_AUTH), INCONNU sans
    réponse."""
    vus = set(resultats_flux)
    for r in (ACCEPTE, ERREUR, REFUS_AUTH):
        if r in vus:
            return r
    return INCONNU


def severite_desync(code_http):
    """Compatibilité : équivaut à severite_selon_resultat(DESYNC, ...).

    HAUTE si le serveur a accepté (2xx) : il aurait dû rejeter (400).

    MOYENNE sinon : tentative visible, mais le serveur s'est montré conforme.
    Code inconnu (réponse absente de la capture) : HAUTE par prudence.
    """
    return severite_selon_resultat("DESYNC_EN_TETE_CORPS",
                                   resultat_reponse(code_http))


def version_obsolete(version, versions_autorisees):
    """Vrai si la version n'est pas dans la liste autorisée par la politique.

    Version inconnue (vide) : on ne conclut pas, faute d'indice.
    """
    if not version or not versions_autorisees:
        return False
    return version not in versions_autorisees


# ---------------------------------------------------------------------------
# Éphémérité : observation d'un serveur sur une fenêtre d'analyse
# ---------------------------------------------------------------------------

def evenement_ecartes(nombre, adresses):
    """Échanges écartés car attribués à NOTRE sonde active (rapport humain, H4).

    Le journal de la sonde est un simple fichier : qui peut l'écrire peut y inscrire son
    propre trafic et devenir invisible. Le signer ne suffirait pas (la même personne lit la
    clé). On rend donc la chose VISIBLE : le tableau de bord affiche ce nombre."""
    from datetime import datetime, timezone
    return {"timestamp": datetime.now(timezone.utc).isoformat(), "evenement": "ECHANGES_ECARTES",
            "nombre": nombre, "adresses": sorted(adresses)[:20]}


def evenement_serveur_observe(ip, port, ts_min, ts_max, nb_requetes, source,
                              versions=(), epoques=(), declare=None, entree=None, reconnu_par=None):
    """Événement de graphe SERVEUR_OBSERVE, commun aux sondes PCAP et Zeek.

    Pourquoi : des travaux récents observent que des serveurs MCP exposés
    disparaissent en quelques jours (docs/ETAT_DE_L_ART.md). Un inventaire qui
    ne garde que "vu / pas vu" perd cette information. On enregistre donc,
    par fenêtre d'analyse (un fichier PCAP, un journal Zeek), la première et
    la dernière observation et le nombre de requêtes.

    "fenetre" identifie la fenêtre de façon stable (même source, même début,
    même serveur -> même identifiant) : rejouer deux fois la même analyse ne
    compte pas deux observations dans Neo4j (peuplement idempotent).
    """
    import hashlib
    from datetime import datetime, timezone
    iso = lambda t: datetime.fromtimestamp(t, tz=timezone.utc).isoformat()
    cle = f"{os.path.basename(str(source))}|{ts_min:.6f}|{ip}|{port}"
    return {
        "timestamp": iso(ts_max), "evenement": "SERVEUR_OBSERVE",
        "serveur_ip": ip, "serveur_port": port,
        "premiere_observation": iso(ts_min), "derniere_observation": iso(ts_max),
        "nb_requetes": nb_requetes,
        "fenetre": hashlib.sha256(cle.encode()).hexdigest()[:16],
        "versions_protocole": sorted(v for v in versions if v),
        "epoques": sorted(e for e in epoques if e),
        # Vrai / faux si une politique était active, None sinon : l'inventaire
        # distingue ainsi "non déclaré" de "aucune politique appliquée".
        "declare": declare,
        # H9 : quelle entrée de la politique, et sur quel critère (Politique.reconnaitre).
        **({"entree": entree, "reconnu_par": reconnu_par} if entree else {}),
    }


# ---------------------------------------------------------------------------
# Réassemblage TCP et découpage des messages HTTP
# ---------------------------------------------------------------------------
#
# Pourquoi : sur du trafic réel, un message HTTP ne tient pas toujours dans un
# seul paquet. Constat sur la capture réelle de mcp-pinot (uvicorn) : les
# en-têtes de la réponse à tools/list arrivent dans un segment, le corps
# (6 795 octets, en transfer-encoding chunked) dans un autre. Lu paquet par
# paquet, le corps était perdu, et avec lui la liste des 15 outils exposés.

def _resoudre(segments):
    """Flux où, pour chaque octet, le PREMIER segment de la liste qui le porte gagne.

    segments : [(décalage, ts, octets)] par ordre de priorité. Un trou (paquet perdu à la
    capture) est sauté. Intervalles disjoints et triés : coût proche de n log n."""
    debuts, blocs = [], []                    # blocs[i] = (début, fin, ts, octets)
    for debut, ts, octets in segments:
        fin, pos = debut + len(octets), debut
        i = bisect.bisect_right(debuts, debut) - 1
        if i >= 0:
            pos = max(pos, blocs[i][1])
        i += 1
        while pos < fin:
            prochain = debuts[i] if i < len(debuts) else fin
            if pos < prochain:
                bout = min(prochain, fin)
                debuts.insert(i, pos)
                blocs.insert(i, (pos, bout, ts, octets[pos - debut:bout - debut]))
                i += 1
            if i >= len(blocs):
                break
            pos = max(pos, blocs[i][1])
            i += 1
    flux, reperes = bytearray(), []
    for _d, _f, ts, octets in blocs:
        reperes.append((len(flux), ts))
        flux.extend(octets)
    return bytes(flux), reperes


def _parcours(arrivee, garder_conflits=False):
    """(flux, repères, longueurs des segments contradictoires), par décalage croissant.

    Un seul passage, coût linéaire après le tri : c'est le chemin de tout trafic normal."""
    flux, reperes, prochain, base_flux = bytearray(), [], None, []
    debuts, conflits = [], []
    for debut, ts, octets in sorted(arrivee, key=lambda x: (x[0], x[1])):
        saut = 0
        if prochain is not None and debut < prochain:
            saut = min(prochain - debut, len(octets))
            i = bisect.bisect_right(debuts, debut) - 1
            pos = base_flux[i] + (debut - debuts[i])
            if flux[pos:pos + saut] != octets[:saut]:
                conflits.append(len(octets))
                if garder_conflits:
                    reperes.append((len(flux), ts))
                    flux.extend(octets)
                    continue
            if saut == len(octets):
                continue
        reperes.append((len(flux), ts))
        debuts.append(debut + saut)
        base_flux.append(len(flux))
        flux.extend(octets[saut:])
        prochain = debut + len(octets)
    return bytes(flux), reperes, conflits


def _sans_maintien(arrivee):
    """Retire les sondes de maintien TCP : un octet NUL qui répète le dernier déjà reçu.

    RFC 9293, 3.8.4 : un poste (Windows surtout) vérifie ainsi, toutes les quelques secondes,
    que l'autre est toujours là. Le destinataire jette cet octet. Vécu le 2026-12-16 : une
    première version n'en tolérait qu'UN par connexion, d'où 4 fausses alertes sur la capture
    tierce CTU-Normal-32. Exiger l'octet nul ferme aussi une évasion : avant, remplacer le seul
    dernier octet d'une requête passait sans être signalé."""
    garde, haut = [], None
    for debut, ts, octets in arrivee:
        if octets == b"\x00" and haut is not None and debut == haut - 1:
            continue
        garde.append((debut, ts, octets))
        haut = debut + len(octets) if haut is None else max(haut, debut + len(octets))
    return garde


def versions_flux(segments):
    """Lectures possibles d'UN sens d'une connexion TCP : [(flux, repères), ...].

    segments : liste de (numero_sequence, timestamp, octets).
    Renvoie UNE lecture dans le cas normal (retransmissions identiques comprises), PLUSIEURS
    quand des segments se contredisent : d'abord « le premier arrivé gagne » (ce que font
    les piles TCP courantes pour des octets déjà reçus), puis « le dernier arrivé gagne »
    (cas où le premier était un faux que le destinataire a jeté : somme de contrôle fausse,
    durée de vie trop courte).

    Pourquoi (pentest du 2026-12-15, L2 et L4) : c'est l'attaque d'insertion de Ptacek et
    Newsham (1998). La sonde ne peut pas savoir laquelle des deux versions le destinataire a
    gardée. L'ancien code les mettait bout à bout : le message devenait illisible et la
    requête disparaissait, sans un mot. On analyse donc toutes les versions, et on le signale.

    repères : [(position_dans_le_flux, ts)], pour dater chaque message par l'arrivée du
    segment qui porte son premier octet.
    """
    segments = [x for x in segments if x[2]]
    if not segments:
        return [(b"", [])]
    # Rebouclage des numéros de séquence (M4.6) : compteur sur 32 bits. Décalage SIGNÉ par
    # rapport au premier segment arrivé : un segment antérieur arrivé en retard passe bien
    # devant (avant : il était rejeté à la fin). Hypothèse : moins de 2 Go par sens.
    base = min(segments, key=lambda x: x[1])[0]
    decale = lambda seq: ((seq - base + (1 << 31)) % (1 << 32)) - (1 << 31)
    arrivee = [(decale(seq), ts, octets) for seq, ts, octets in
               sorted(segments, key=lambda x: x[1])]

    flux, reperes, conflits = _parcours(_sans_maintien(arrivee))
    if not conflits:
        return [(flux, reperes)]
    # Trois lectures. La dernière met bout à bout TOUTES les versions : avec trois versions des
    # mêmes octets, la vraie au milieu, ni la première ni la dernière arrivée ne la montrent.
    arrivee = _sans_maintien(arrivee)
    versions = [_resoudre(arrivee), _resoudre(arrivee[::-1]), _parcours(arrivee, True)[:2]]
    uniques = []
    for v in versions:
        if all(v[0] != u[0] for u in uniques):
            uniques.append(v)
    return uniques


def reassembler_flux(segments):
    """Lecture la plus probable d'un sens d'une connexion : (flux, repères).
    Voir versions_flux, qui donne aussi la lecture concurrente s'il y en a une."""
    return versions_flux(segments)[0]


# Taille d'un bloc « chunked » : des chiffres hexadécimaux, rien d'autre (RFC 9112, 7.1).
_TAILLE_BLOC = re.compile(rb"[0-9A-Fa-f]{1,16}")
_LONGUEUR = re.compile(r"[0-9]{1,18}")
# Fin des en-têtes : ligne vide. Des serveurs acceptent LF seul (RFC 9112, 2.2) : ne
# reconnaître que CRLF rendait ces requêtes invisibles (audit, constat 8).
_FIN_ENTETES = re.compile(rb"\r?\n\r?\n")
_STATUT = re.compile(r"HTTP/\S+\s+(\d{3})\b")
CORPS_DECOMPRESSE_MAX = 4 * 1024 * 1024      # borne anti « bombe » de décompression


def _decoder_chunked(donnees, debut):
    """Décode un corps chunked à partir de 'debut'. Renvoie (corps, fin)."""
    corps, pos = bytearray(), debut
    while True:
        fin_ligne = donnees.find(b"\n", pos)
        if fin_ligne < 0:
            return bytes(corps), len(donnees)       # flux tronqué
        taille_txt = donnees[pos:fin_ligne].split(b";")[0].strip()
        # M10 (2026-12-11) : int(x, 16) accepte « -6 ». Une taille négative faisait RECULER
        # la position : boucle infinie, un seul message bloquait la sonde pour toujours.
        if not _TAILLE_BLOC.fullmatch(taille_txt):
            return bytes(corps), len(donnees)
        taille = int(taille_txt, 16)
        pos = fin_ligne + 1
        if taille == 0:
            # Fin du corps : sauter les éventuels en-têtes de fin + ligne vide.
            fin = _FIN_ENTETES.search(donnees, pos - 2)
            return bytes(corps), (fin.end() if fin else len(donnees))
        corps.extend(donnees[pos:pos + taille])
        pos += taille
        pos += 2 if donnees[pos:pos + 2] == b"\r\n" else 1


_CHARSET = re.compile(r"charset\s*=\s*[\"']?\s*([^\s;\"',]+)", re.IGNORECASE)


def charset_suspect(en_tetes):
    """Jeu de caractères déclaré qui CHANGE la lecture d'un JSON écrit en ASCII, ou None.

    Pentest du 2026-12-15 (L1) : avec « charset=utf-7 », le SDK TypeScript 1.23.0 décode le
    corps et l'exécute, alors que les deux sondes n'y voyaient pas de JSON. JSON impose UTF-8
    (RFC 8259, 8.1) : déclarer autre chose est déjà un signal. Les jeux où l'ASCII garde son
    sens (latin-1, windows-1252...) ne cachent rien et ne sont PAS signalés : des clients
    anciens les déclarent sans malice."""
    m = _CHARSET.search(str(en_tetes.get("content-type", "")))
    if not m:
        return None
    nom = m.group(1).lower()[:40]
    if nom.startswith("utf-7") or nom in ("utf7", "utf7imap", "unicode-1-1-utf-7"):
        return nom
    try:
        info = codecs.lookup(nom)
        if not getattr(info, "_is_text_encoding", True):
            return nom                                  # « zlib », « hex »... : pas du texte
        temoin = bytes(range(32, 127))
        return None if info.decode(temoin, "ignore")[0] == temoin.decode("ascii") else nom
    except Exception:                                   # inconnu de Python : lecture incertaine
        return nom


def _lire_selon_charset(octets, nom):
    """Texte lu avec le jeu déclaré, ou None si la sonde ne sait pas le lire."""
    if "utf-7" in nom or "utf7" in nom:
        if "imap" in nom:               # variante des boîtes aux lettres (RFC 3501, 5.1.3)
            octets = re.sub(rb"&([^-]*)-", lambda m: b"+" + m.group(1).replace(b",", b"/") + b"-",
                            octets.replace(b"+", b"+-"))
        nom = "utf-7"
    if nom in ("punycode", "idna", "unicode_escape", "raw_unicode_escape", "undefined"):
        return None                     # pas des jeux de caractères du web
    try:
        return octets.decode(nom, errors="ignore").lstrip("\ufeff")
    except Exception:
        return None


def _texte_corps(octets, en_tetes):
    """Corps en texte, comme le lirait un serveur (audit, constat 8).

    Sans cela, trois écritures ordinaires d'un même JSON échappaient à la sonde : corps
    compressé (Content-Encoding), codé en UTF-16 ou UTF-32, précédé d'une marque BOM."""
    codage = en_tetes.get("content-encoding", "").lower()
    if octets and ("gzip" in codage or "deflate" in codage):
        for fenetre in (47, -15):            # 47 : gzip ou zlib, détecté ; -15 : deflate brut
            try:
                octets = zlib.decompressobj(fenetre).decompress(octets, CORPS_DECOMPRESSE_MAX)
                break
            except zlib.error:
                continue
    # L1 : le serveur peut suivre le charset déclaré (SDK TypeScript) ou l'ignorer (SDK
    # Python) : on garde la lecture déclarée si elle donne du JSON-RPC, l'usuelle sinon. Le
    # charset suspect est signalé dans TOUS les cas par la sonde.
    suspect = charset_suspect(en_tetes) if octets else None
    if suspect:
        texte = _lire_selon_charset(octets, suspect)
        if texte and extraire_tous_json_rpc(texte):
            return texte
    encodage = "utf-8"
    if octets[:2] in (b"\xff\xfe", b"\xfe\xff") or b"\0" in octets[:4]:
        # Marque BOM, ou octets nuls d'un JSON en UTF-16/32 (RFC 4627, section 3).
        encodage = json.detect_encoding(octets)
    return octets.decode(encodage, errors="ignore").lstrip("﻿")


_DEBUT_REQUETE = re.compile(
    rb"(?:GET|POST|PUT|DELETE|HEAD|OPTIONS|PATCH) [^ \r\n]+ HTTP/1\.[01]\r?\n")


def decouper_messages_http(flux, methodes_requetes=()):
    """Découpe un flux d'octets en messages HTTP successifs (keep-alive).

    Renvoie une liste de dicts {position, premiere_ligne, en_tetes, corps}.
    Longueur du corps (RFC 9112, 6.3) : aucune pour 1xx, 204, 304 et la réponse à HEAD ;
    sinon chunked (qui l'emporte sur Content-Length) ; sinon Content-Length ; sinon
    (réponse sans longueur, par exemple un flux SSE) jusqu'à la fin des données.

    methodes_requetes : méthodes HTTP des requêtes de l'autre sens, dans l'ordre, pour
    reconnaître les réponses à HEAD. Les réponses INTERMÉDIAIRES (100, 103...) ne sont pas
    renvoyées : elles ne répondent pas à la requête (audit, constat 4 : elles avalaient la
    vraie réponse et décalaient l'appariement réponse / requête).
    """
    messages, pos, nb_reponses = [], 0, 0
    # M10 (audit, constat 2) : des lignes parasites suivies d'une seule ligne vide rendaient
    # le découpage quadratique (120 Ko : 13,6 s) : pour CHAQUE ligne, on relançait la
    # recherche de la ligne vide jusqu'au bout du flux et on décodait tout le bloc. La
    # première ligne vide après `pos` ne change pas tant qu'on ne l'a pas dépassée : on la
    # mémorise ; et on ne décode que la première ligne pour décider. Coût linéaire.
    memo = None
    while pos < len(flux):
        if memo is None or memo.start() < pos:
            memo = _FIN_ENTETES.search(flux, pos)
        if memo is None:
            break
        fin_entetes, debut_corps = memo.start(), memo.end()
        fin_ligne = flux.find(b"\n", pos, fin_entetes)
        fin_ligne = fin_entetes if fin_ligne < 0 else fin_ligne
        premiere = flux[pos:fin_ligne].decode("utf-8", errors="ignore").strip()
        if not (premiere.startswith("HTTP/") or " HTTP/" in premiere):
            # Pas un début de message HTTP (données hors protocole) : on
            # cherche le prochain début plausible plutôt que d'abandonner.
            suivant = flux.find(b"\n", pos)
            if suivant < 0:
                break
            pos = suivant + 1
            continue
        lignes = flux[pos:fin_entetes].decode("utf-8", errors="ignore").split("\n")
        en_tetes = {}
        for ligne in lignes[1:]:
            if ":" in ligne:
                cle, _, valeur = ligne.partition(":")
                en_tetes[cle.strip().lower()] = valeur.strip()
        est_reponse = premiere.startswith("HTTP/")
        sans_corps = False
        if est_reponse:
            m = _STATUT.match(premiere)
            code = int(m.group(1)) if m else None
            if code is not None and 100 <= code < 200 and code != 101:
                pos = debut_corps
                continue
            sans_corps = (code in (101, 204, 304)
                          or (nb_reponses < len(methodes_requetes)
                              and methodes_requetes[nb_reponses] == "HEAD"))
            nb_reponses += 1
        if sans_corps:
            corps, fin = b"", debut_corps
        elif "chunked" in en_tetes.get("transfer-encoding", "").lower():
            corps, fin = _decoder_chunked(flux, debut_corps)
        elif "content-length" in en_tetes:
            n = en_tetes["content-length"]
            n = int(n) if _LONGUEUR.fullmatch(n) else 0
            corps, fin = flux[debut_corps:debut_corps + n], debut_corps + n
        elif est_reponse:
            corps, fin = flux[debut_corps:], len(flux)
        else:
            # Requête sans longueur déclarée : HTTP/1.1 voudrait un corps
            # vide, mais un client malformé (ou une capture forgée) peut y
            # mettre des données. On prend tout jusqu'à la prochaine ligne de
            # requête valide : sans effet sur le trafic conforme, qui déclare
            # toujours sa longueur, et plus robuste face au trafic anormal.
            suite = _DEBUT_REQUETE.search(flux, debut_corps)
            fin = suite.start() if suite else len(flux)
            corps = flux[debut_corps:fin]
        messages.append({"position": pos, "premiere_ligne": premiere,
                         "en_tetes": en_tetes,
                         "corps": _texte_corps(corps, en_tetes)})
        pos = max(fin, pos + 1)
    return messages


# ---------------------------------------------------------------------------
# Fréquence anormale (M4.2) : règle commune aux deux sondes
# ---------------------------------------------------------------------------

# Calibration de LABORATOIRE (scripts/calibrer_frequence.py, corpus v1) :
# au plus 9 requêtes MCP en 10 s par couple (client, serveur) sur 5 séquences
# réelles d'agent ; seuil = 9 x marge 2 = 18. À remplacer par une baseline sur
# trafic consenti. La politique peut redéfinir ces valeurs.
FREQUENCE_FENETRE_DEFAUT = 10
FREQUENCE_SEUIL_DEFAUT = 18


def alertes_frequence(horodatages, fenetre=FREQUENCE_FENETRE_DEFAUT,
                      seuil=FREQUENCE_SEUIL_DEFAUT, ts_iso=""):
    """FREQUENCE_ANORMALE par couple (client, serveur).

    horodatages : {(ip_client, ip_serveur, port_serveur): [secondes Unix]}.
    Par couple et non par serveur : dix agents légitimes qui parlent au même
    serveur ne font pas une rafale ; un seul client qui en émet beaucoup, si.
    """
    alertes = []
    for (ip_c, ip_s, port_s), liste in sorted(horodatages.items(), key=str):
        h = sorted(liste)
        # M10 (audit, constat 2) : fenêtre glissante à deux curseurs, coût linéaire. La
        # liste étant triée, les instants à moins de `fenetre` de h[i] forment un bloc
        # contigu qui commence en i : même résultat que l'ancien recomptage complet.
        nb_max, j = 0, 0
        for i, t in enumerate(h):
            j = max(j, i)
            while j < len(h) and h[j] - t <= fenetre:
                j += 1
            nb_max = max(nb_max, j - i)
        if nb_max >= seuil:
            alertes.append({
                "timestamp": ts_iso, "source": "mcp-rachidar",
                "type": "FREQUENCE_ANORMALE", "cve": None, "severite": "MOYENNE",
                "serveur_ip": ip_s, "serveur_port": port_s, "client_ip": ip_c,
                "nb_appels": nb_max, "fenetre_secondes": fenetre, "seuil": seuil,
                "detail": (f"{nb_max} appels MCP en {fenetre} s depuis {ip_c} "
                           f"(seuil {seuil}, calibration de laboratoire)"),
            })
    return alertes


# ---------------------------------------------------------------------------
# Connectivité sortante des serveurs MCP (M4.9)
# ---------------------------------------------------------------------------
#
# Pourquoi : un serveur MCP agit souvent comme "deputy" (il relaie vers une
# base, une API). La NSA (page 14) range la "connectivité Internet non
# régulée" parmi les catégories à rechercher. Si un serveur MCP contacte une
# destination non prévue, c'est soit une exfiltration, soit un confused deputy
# détourné (cas réel du labo : mcp-pinot relaie vers fake-pinot). On corrèle
# donc les connexions SORTANTES initiées par l'IP d'un serveur MCP connu.
#
# Limite importante : derrière un NAT ou un proxy, l'IP source du flux sortant
# n'est plus celle du serveur, et l'attribution est perdue (docs à l'appui).

# Adresses réservées aux exemples (RFC 5737, RFC 3849) : Python les dit « privées », elles
# représentent ici l'Internet des captures de démonstration.
_RESEAUX_DOCUMENTATION = [ipaddress.ip_network(r) for r in (
    "192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24", "2001:db8::/32")]
PORTS_UDP_INFRA = {53, 67, 123, 5353}        # DNS, DHCP, heure, mDNS


def sortie_udp_a_signaler(ip_dest, port_dest):
    """Faux pour les services ordinaires d'un réseau INTERNE (DNS, DHCP, heure).

    Pentest L9 : les sorties UDP (QUIC, DNS vers l'extérieur) étaient invisibles. Tout
    signaler noierait l'analyste sous le DNS interne de chaque serveur ; vers une adresse
    PUBLIQUE, en revanche, même le port 53 mérite un regard (tunnel DNS)."""
    import ipaddress
    try:
        ip = ipaddress.ip_address(str(ip_dest))
        port = int(port_dest)
    except ValueError:
        return False
    if ip.is_multicast or ip.is_link_local or str(ip) == "255.255.255.255":
        return False
    interne = ip.is_private and not any(ip in r for r in _RESEAUX_DOCUMENTATION if r.version == ip.version)
    return not (interne and port in PORTS_UDP_INFRA)


def alertes_connectivite_sortante(flux_sortants, ip_serveurs_mcp, politique,
                                  ts_iso="", confirmes=None):
    """CONNECTIVITE_SORTANTE_NON_DECLAREE.

    flux_sortants : itérable de (ip_init, ip_dest, port_dest).
    ip_serveurs_mcp : ensemble des IP identifiées comme serveurs MCP.
    politique : fournit sorties_autorisees(ip_serveur) -> ensemble de
                (hote_ou_ip, port) ; sans politique, aucune alerte.
    confirmes : sorties où la destination a RÉPONDU ; None si la source ne le dit pas.
                Pentest L8 : UN paquet forgé suffisait à accuser un serveur en HAUTE.
    """
    if politique is None:
        return []
    alertes, vus = [], set()
    for ip_init, ip_dest, port_dest in flux_sortants:
        if ip_init not in ip_serveurs_mcp:
            continue
        cle = (ip_init, ip_dest, str(port_dest))
        if cle in vus:
            continue
        vus.add(cle)
        if politique.sortie_autorisee(ip_init, ip_dest, port_dest):
            continue
        alertes.append({
            "timestamp": ts_iso, "source": "mcp-rachidar",
            "type": "CONNECTIVITE_SORTANTE_NON_DECLAREE", "cve": None,
            "severite": "HAUTE", "serveur_ip": ip_init,
            "destination_ip": ip_dest, "destination_port": port_dest,
            "detail": (f"Le serveur MCP {ip_init} contacte {ip_dest}:{port_dest}, "
                       "destination non déclarée dans la politique"),
        })
        if confirmes is not None and (ip_init, ip_dest, port_dest) not in confirmes:
            alertes[-1].update(
                severite="MOYENNE", connexion_confirmee=False,
                detail=alertes[-1]["detail"] + " ; aucune réponse vue : connexion refusée, ou "
                "paquet forgé pour accuser ce serveur")
    return alertes


# ---------------------------------------------------------------------------
# Tentatives d'évasion (pentest du 2026-12-15)
# ---------------------------------------------------------------------------
#
# Principe : la sonde ne se tait JAMAIS. Quand quelque chose l'empêche de lire un échange,
# ou lui en montre deux versions, elle le dit, même si elle ne sait pas ce qui se cachait.

MOTIFS_EVASION = {
    "charset": "corps JSON annoncé dans un jeu de caractères inhabituel, que certains serveurs "
               "décodent et que des outils de surveillance ne lisent pas",
    "segments_contradictoires": "deux versions différentes des mêmes octets TCP : l'une a pu être "
                                "fabriquée pour tromper la surveillance ; les deux sont analysées",
    "donnees_apres_rst": "le poste a coupé la connexion (RST) puis a continué à envoyer : fausse "
                         "coupure possible",
    "nom_outil_illisible": "appel d'un outil dont le nom n'a pas pu être lu dans le corps",
    "lot_excessif": "lot JSON-RPC contenant trop d'appels différents pour être tous détaillés",
    "fragments_perdus": "paquets IP découpés en morceaux que la sonde n'a pas pu recoller",
}


def alerte_evasion(ts_iso, motif, serveur, client, methode=None, precision=""):
    """Alerte EVASION_SUSPECTE, commune aux sondes PCAP et Zeek."""
    return {
        "timestamp": ts_iso, "source": "mcp-rachidar", "type": "EVASION_SUSPECTE",
        "cve": None, "severite": "MOYENNE", "motif": motif,
        "serveur_ip": serveur[0], "serveur_port": serveur[1],
        "client_ip": client[0], "client_port": client[1], "methode": methode,
        "detail": MOTIFS_EVASION[motif] + (f" ({precision})" if precision else ""),
    }


# ---------------------------------------------------------------------------
# Identité de serveur et usurpation par l'en-tête Host (M4.6)
# ---------------------------------------------------------------------------
#
# Un serveur MCP est identifié par le couple (IP, port), pas par son en-tête
# Host : le Host est fourni par le CLIENT et donc falsifiable. Quand un même
# (IP, port) est contacté sous plusieurs identités d'hôte distinctes, c'est le
# signe d'un rebinding DNS (le navigateur victime croit joindre un domaine
# public, mais atteint une IP locale) ou d'un hébergement virtuel trompeur.

def _identite_hote(nom, ip_serveur):
    """Replie les formes locales équivalentes en une seule identité 'local'.

    localhost, 127.0.0.1, ::1 et l'IP du serveur désignent le même hôte : les
    compter comme des identités différentes serait un faux positif."""
    n = _nom_hote(nom).lower() if nom else ""
    if n in ("", "localhost", "127.0.0.1", "::1", str(ip_serveur).lower()):
        return "local"
    return n


def extraire_sni(octets):
    """9B.6 : nom demandé (SNI) dans un enregistrement TLS ClientHello, ou None.

    Structure fixée par la norme (RFC 8446, section 4.1.2 ; extension
    server_name, RFC 6066). Lecture bornée : toute incohérence de longueur rend
    None (jamais d'exception sur des octets arbitraires)."""
    try:
        d = bytes(octets)
        if len(d) < 44 or d[0] != 0x16 or d[5] != 0x01:     # handshake, ClientHello
            return None
        i = 5 + 4 + 2 + 32                                    # en-têtes, version, aléa
        i += 1 + d[i]                                         # identifiant de session
        i += 2 + int.from_bytes(d[i:i + 2], "big")            # suites de chiffrement
        i += 1 + d[i]                                         # compression
        fin = min(len(d), i + 2 + int.from_bytes(d[i:i + 2], "big"))
        i += 2
        while i + 4 <= fin:
            typ, lg = int.from_bytes(d[i:i + 2], "big"), int.from_bytes(d[i + 2:i + 4], "big")
            i += 4
            if typ == 0 and i + 5 <= fin:                     # server_name
                n = int.from_bytes(d[i + 3:i + 5], "big")
                nom = d[i + 5:i + 5 + n].decode("ascii")
                return nom.rstrip(".").lower() or None
            i += lg
    except (IndexError, UnicodeDecodeError):
        return None
    return None


def alertes_sni_rebinding(observations, politique):
    """9B.6 : nom TLS (SNI) inconnu vers un serveur DÉCLARÉ (rebinding en HTTPS).

    En HTTPS, l'en-tête Host est chiffré ; mais le navigateur d'une victime de
    rebinding demande, dans la poignée de main, le nom de l'ATTAQUANT à
    l'adresse d'un serveur interne (mesuré en M9.7, point j). Il refuse ensuite
    le certificat (nom légitime) : le serveur n'est pas compromis, le POSTE est à
    vérifier. Même jugement de légitimité que REBINDING_DNS
    (verifier_incoherence_host : noms déclarés, domaines internes, noms courts).

    observations : [(ts, ip_client, port_client, ip_serveur, port_serveur, sni)].
    Serveur déclaré = IP déclarée dans la politique, ou nom déclaré déjà vu en
    SNI vers la même adresse et le même port. Sans politique : rien (on ne sait
    pas quels serveurs sont les nôtres)."""
    if politique is None:
        return []
    from datetime import datetime, timezone
    declares = set()
    for _ts, _ci, _cp, si, sp, sni in observations:
        if politique.entree_pour(si, sp, [sni] if sni else []):
            declares.add((si, int(sp)))
    alertes = []
    for ts, ci, cp, si, sp, sni in observations:
        if not sni or (si, int(sp)) not in declares:
            continue
        incoherent, nom = verifier_incoherence_host(
            {"host": sni}, si, politique.hotes_declares(sp),
            politique.domaines_internes, politique.noms_courts_internes)
        if not incoherent:
            continue
        alertes.append({
            "timestamp": datetime.fromtimestamp(float(ts), tz=timezone.utc).isoformat(),
            "source": "mcp-rachidar", "type": "REBINDING_SNI", "cve": None,
            "severite": "MOYENNE", "resultat": "INCONNU",
            "serveur_ip": si, "serveur_port": int(sp), "client_ip": ci, "client_port": cp,
            "methode": None, "sni": nom,
            "detail": (f"Poignée de main TLS vers le serveur déclaré {si}:{sp} avec le nom "
                       f"« {nom} », absent de ses noms légitimes : rebinding probable en "
                       "HTTPS ; poste à vérifier, souvent victime d'une page piégée"),
        })
    return alertes


def alertes_hotes_multiples(hosts_par_serveur, ts_iso=""):
    """HOTES_MULTIPLES : un (IP, port) vu sous plusieurs identités d'hôte.

    hosts_par_serveur : {(ip, port): ensemble de valeurs Host observées}.
    Sévérité MOYENNE : signal de corrélation, pas une preuve d'attaque (un
    reverse proxy légitime peut présenter plusieurs noms). La liste des hôtes
    aide l'analyste à trancher.
    """
    alertes = []
    for (ip, port), hosts in sorted(hosts_par_serveur.items(), key=str):
        identites = {_identite_hote(h, ip) for h in hosts if h}
        if len(identites) >= 2:
            alertes.append({
                "timestamp": ts_iso, "source": "mcp-rachidar",
                "type": "HOTES_MULTIPLES", "cve": None, "severite": "MOYENNE",
                "serveur_ip": ip, "serveur_port": port,
                "hotes_observes": sorted(h for h in hosts if h),
                "detail": (f"Le serveur {ip}:{port} est contacté sous "
                           f"{len(identites)} identités d'hôte distinctes "
                           f"(usurpation Host ou rebinding possible)"),
            })
    return alertes
