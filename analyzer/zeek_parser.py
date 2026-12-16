#!/usr/bin/env python3
"""
MCP-RachiDAR : lecture des journaux Zeek (http.log) pour la détection MCP.

Pourquoi : en déploiement SOC réel, Zeek est souvent déjà en place et produit
des journaux structurés en continu. Ce module lit un http.log Zeek (format
JSON ou TSV) et produit les MÊMES alertes JSON Lines que l'analyseur PCAP,
en réutilisant les règles de analyzer/mcp_common.py (source unique).

Deux niveaux de visibilité, selon que le paquet Zeek du projet
(zeek-mcp-rachidar/) est chargé ou non :

  http.log standard (sans le paquet) :
    - présence d'un serveur MCP : champ `uri` (ex. /mcp) ;
    - rebinding DNS : champ `host` comparé à l'IP serveur `id.resp_h` ;
    - PAS d'authentification ni de méthode MCP (ni en-têtes, ni corps).

  http.log enrichi par zeek-mcp-rachidar :
    - `auth_present` : présence d'un en-tête d'authentification (jamais sa
      valeur) -> AUTH_ABSENTE devient décidable ;
    - `mcp_method_body` : méthode JSON-RPC lue au début du corps
      -> INVENTAIRE_OUTILS_EXPOSE devient décidable ;
    - `mcp_tool_name_body` : nom de l'outil d'un tools/call lu dans le corps
      (jamais les arguments) -> OUTIL_NON_AUTORISE sur l'époque héritée ;
    - `mcp_method_header`, `mcp_name_header`, `mcp_protocol_version` :
      en-têtes de la révision 2026-07-28 du protocole.

Ce qui reste invisible même avec le paquet : le contenu des réponses (liste
des outils exposés) et clientInfo, donc le graphe agents/outils complet.

Chasse rétroactive : l'argument peut être un DOSSIER de journaux archivés
(par exemple l'arborescence logs/AAAA-MM-JJ/http.HH:MM:SS-HH:MM:SS.log.gz
qu'écrit Zeek en production), filtré par --depuis et --jusqua. Un serveur MCP
éphémère, disparu depuis, se retrouve ainsi dans les archives.

Usage :
  python3 analyzer/zeek_parser.py http.log --logfile logs/mcp-rachidar.log
  python3 analyzer/zeek_parser.py /archives/zeek --depuis 2026-10-01 \
      --jusqua 2026-10-24 --graphlog logs/mcp-graph.log
"""

import os
import sys
import gzip
import json
import argparse

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from mcp_common import (                      # noqa: E402
    charger_json,
    MCP_METHODS, META_VERSION, ecrire_jsonl, evaluer_requete,
    sortie_udp_a_signaler, alerte_evasion, charset_suspect, MOTIFS_EVASION, _texte_borne,
    verifier_incoherence_host,
    detecter_version_protocole, verifier_desync,
    resultat_reponse, severite_selon_resultat, resultat_serveur,
    motif_rebinding, alertes_frequence, FREQUENCE_FENETRE_DEFAUT,
    FREQUENCE_SEUIL_DEFAUT, alertes_connectivite_sortante, alertes_sni_rebinding,
    alertes_hotes_multiples, evenement_ecartes, evenement_serveur_observe,
)
from politique import (                       # noqa: E402
    Politique, alertes_politique_requete, alertes_serveurs_non_declares,
)
from datetime import datetime, timezone       # noqa: E402

# Indices d'URI considérés comme révélateurs d'un endpoint MCP.
INDICES_URI_MCP = ("/mcp", "/sse", "/messages")

# Colonnes ajoutées par le paquet zeek-mcp-rachidar. Leur présence dans une
# ligne prouve que le paquet était chargé lors de la production du journal.
CHAMP_AUTH = "auth_present"
CHAMP_METHODE_CORPS = "mcp_method_body"

# Métadonnées de chaque type d'alerte (identiques à l'analyseur PCAP).
META_ALERTES = {
    "AUTH_ABSENTE": ("CVE-2025-49596", "CRITIQUE",
                     "Requête MCP sans en-tête d'authentification (source Zeek)"),
    "REBINDING_DNS": ("CVE-2025-66414", "HAUTE",
                      "En-tête Host incohérent avec l'IP serveur (source Zeek)"),
    "INVENTAIRE_OUTILS_EXPOSE": ("CVE-2026-49257", "CRITIQUE",
                                 "Inventaire des outils MCP demandé sans "
                                 "authentification (source Zeek)"),
}


def _lignes_utiles(flux):
    for ligne in flux:
        ligne = ligne.rstrip("\n")
        if ligne:
            yield ligne


def lire_http_log(chemin):
    """Retourne une liste de dicts normalisés depuis un http.log JSON ou TSV.

    Les archives Zeek sont compressées (.gz) : on les lit sans décompresser
    sur disque, pour ne rien écrire chez l'utilisateur.
    """
    ouvrir = gzip.open if str(chemin).endswith(".gz") else open
    with ouvrir(chemin, "rt", encoding="utf-8") as f:
        contenu = list(_lignes_utiles(f))
    if not contenu:
        return []
    # JSON : chaque ligne est un objet JSON (LogAscii::use_json=T)
    if contenu[0].lstrip().startswith("{"):
        # M10.4 : une ligne tronquée (rotation pendant l'écriture), piégée ou qui
        # n'est pas un objet est ignorée et COMPTÉE ; avant, elle arrêtait tout.
        enregs = [d for d in map(charger_json, contenu) if isinstance(d, dict)]
        if len(enregs) < len(contenu):
            print(f"[AVERTISSEMENT] {chemin} : {len(contenu) - len(enregs)} ligne(s) "
                  "illisible(s) ignorée(s)", file=sys.stderr)
        return enregs
    # Sinon TSV avec en-têtes #fields / #types
    return _lire_tsv(contenu)


def _lire_tsv(lignes):
    champs, sep = None, "\t"
    enregistrements = []
    for ligne in lignes:
        if ligne.startswith("#separator"):
            # M10.4 (F12, campagne du 2026-12-09) : « #separator » sans valeur (journal
            # tronqué) faisait planter la lecture : on garde alors le séparateur courant.
            morceaux = ligne.split(" ", 1)
            if len(morceaux) == 2 and morceaux[1].strip():
                sep = morceaux[1].strip().replace("\\x09", "\t")
            continue
        if ligne.startswith("#fields"):
            # #fields est séparé par le séparateur courant
            champs = ligne.split(sep)[1:]
            continue
        if ligne.startswith("#"):
            continue
        if champs is None:
            continue
        valeurs = ligne.split(sep)
        enreg = {}
        for i, nom in enumerate(champs):
            enreg[nom] = valeurs[i] if i < len(valeurs) else "-"
        enregistrements.append(enreg)
    return enregistrements


def trouver_journaux_http(dossier):
    """Tous les http*.log et http*.log.gz sous un dossier, triés par chemin.

    Le tri par chemin suit l'ordre chronologique de l'arborescence Zeek
    (dossiers AAAA-MM-JJ, fichiers horodatés).
    """
    trouves = []
    for racine, _dossiers, fichiers in os.walk(dossier):
        for nom in fichiers:
            if nom.startswith("http") and (nom.endswith(".log") or nom.endswith(".log.gz")):
                trouves.append(os.path.join(racine, nom))
    return sorted(trouves)


def ts_epoch(enreg):
    """Horodatage Zeek en secondes Unix (JSON : nombre ; TSV : chaîne ;
    option json_timestamps ISO 8601 : chaîne datée). None si illisible."""
    v = enreg.get("ts")
    if v in (None, "", "-"):
        return None
    try:
        t = float(v)
    except (TypeError, ValueError):
        try:
            t = datetime.fromisoformat(str(v).replace("Z", "+00:00")).timestamp()
        except (ValueError, OverflowError):
            return None
    # M10.4 : NaN, infini ou date hors de l'an 1970..9999 rendaient la conversion en
    # date impossible plus loin (OverflowError) : horodatage illisible.
    return t if 0 <= t < 253402300800 else None


def borne_date(texte, fin=False):
    """'2026-10-24' ou date ISO complète -> secondes Unix (UTC).

    Une date seule en borne de fin couvre toute la journée (jusqu'à 23:59:59),
    ce qu'attend un analyste qui écrit --jusqua 2026-10-24.
    """
    if texte is None:
        return None
    d = datetime.fromisoformat(texte)
    if d.tzinfo is None:
        d = d.replace(tzinfo=timezone.utc)
    if fin and len(texte) == 10:
        return d.timestamp() + 86400 - 1e-6
    return d.timestamp()


def _iso(t):
    return datetime.fromtimestamp(t, tz=timezone.utc).isoformat() if t is not None else ""


def _val(enreg, cle, defaut="", liste_ok=False):
    v = enreg.get(cle, defaut)
    # M10.4 : un champ attendu SCALAIRE qui arrive en liste ou en objet (journal
    # altéré ; Zeek ne le produit pas) est traité comme absent. Seuls les champs
    # vecteurs de Zeek (cert_chain_fps) sont lus avec liste_ok=True.
    if isinstance(v, (list, dict)) and not liste_ok:
        return ""
    # Zeek note les champs absents "-" en TSV ("(empty)" pour un ensemble vide)
    return "" if v in ("-", "(empty)", None) else v


def _booleen(valeur):
    """Booléen Zeek : true/false en JSON, T/F en TSV. None si indéterminé."""
    if isinstance(valeur, bool):
        return valeur
    if valeur in ("T", "true"):
        return True
    if valeur in ("F", "false"):
        return False
    return None


def _chemin_uri(uri):
    """Chemin seul de l'URI : sans query (?), sans fragment (#), sans slash
    final superflu. '/mcp/' et '/mcp?x=1' donnent '/mcp'."""
    chemin = str(uri).split("?", 1)[0].split("#", 1)[0]     # M10.4 : uri numérique
    if len(chemin) > 1:
        chemin = chemin.rstrip("/")
    return chemin or "/"


def _est_mcp(enreg):
    """Requête MCP si le CHEMIN de l'URI EST un endpoint MCP, OU si le paquet a
    lu une méthode MCP dans le corps.

    Critère URI : le chemin doit être EXACTEMENT un endpoint MCP (/mcp, /sse,
    /messages), pas seulement contenir cette sous-chaîne. Un vrai site peut
    servir des ressources sous un préfixe /mcp/ sans aucun rapport avec Model
    Context Protocol (ex. /mcp/prod/v-432/default/mcpDesktop.css, observé sur du
    trafic tiers réel en M5.3) : de tels chemins ne doivent PAS être pris pour
    du MCP. Le second critère (méthode JSON-RPC dans le corps) couvre, lui, un
    serveur MCP exposé sur une URI quelconque.
    """
    if _chemin_uri(_val(enreg, "uri")) in INDICES_URI_MCP:
        return True
    methode = _val(enreg, CHAMP_METHODE_CORPS)
    if methode not in MCP_METHODS:
        return False
    # Garde-fou confusabilité (M6.3) : `initialize` est partagé avec LSP. Un
    # `initialize` MCP porte params.protocolVersion ; le paquet le lit dans
    # mcp_protocol_version_body. Un `initialize` LSP n'en a pas -> non MCP.
    if methode == "initialize":
        return bool(_val(enreg, "mcp_protocol_version_body"))
    return True


def _paquet_charge(enregistrements):
    return any(CHAMP_AUTH in e for e in enregistrements)


def _en_tetes_mcp(enreg):
    """En-têtes MCP journalisés par le paquet, au format de mcp_common."""
    en_tetes = {}
    for champ, nom in (("mcp_method_header", "mcp-method"),
                       ("mcp_name_header", "mcp-name"),
                       ("mcp_protocol_version", "mcp-protocol-version")):
        if _val(enreg, champ):
            en_tetes[nom] = _val(enreg, champ)
    return en_tetes


def _appels_du_lot(enreg):
    """Une ligne par appel d'un lot JSON-RPC (champ mcp_lot du paquet), ou la ligne seule.

    Pentest L5 : le serveur exécute TOUS les appels du lot. JSON : liste ; TSV : texte aux
    éléments séparés par des virgules (celles d'un nom sont écrites \\x2c par Zeek)."""
    lot = _val(enreg, "mcp_lot", liste_ok=True)
    if isinstance(lot, str):
        lot = [x.replace("\\x2c", ",") for x in lot.split(",")] if lot else []
    if not isinstance(lot, list) or not lot:
        return [enreg]
    lignes = []
    for appel in lot[:1000]:
        methode, _, nom = str(appel).partition(" ")
        e = dict(enreg, mcp_method_body=methode, mcp_tool_name_body=nom or None)
        if methode == "tools/call" and not nom:
            e["mcp_nom_illisible"] = True
        lignes.append(e)
    return lignes


def _evasions(enreg, mcp):
    """[(motif, précision)] : ce que le paquet a signalé comme illisible ou contradictoire."""
    trouves = []
    charset = _val(enreg, "mcp_charset")
    suspect = charset_suspect({"content-type": f"charset={charset}"}) if charset else None
    if suspect and (mcp or "utf-7" in suspect or "utf7" in suspect):
        trouves.append(("charset", f"charset={suspect}"))
    anomalie = _val(enreg, "mcp_anomalie_tcp")
    if mcp and anomalie in MOTIFS_EVASION:
        trouves.append((anomalie, ""))
    if _booleen(enreg.get("mcp_nom_illisible")):
        entete = _val(enreg, "mcp_name_header")
        trouves.append(("nom_outil_illisible",
                        f"l'en-tête annonce « {_texte_borne(entete, 80)} », non vérifié" if entete else ""))
    if _booleen(enreg.get("mcp_lot_excessif")):
        trouves.append(("lot_excessif", ""))
    return trouves


def evaluer_enregistrement(enreg, hotes_declares=None, politique=None):
    """Applique les règles de mcp_common à une ligne de http.log.

    Retourne (types_alertes, host_declare). Quand l'authentification n'est
    pas journalisée (paquet absent), les règles qui en dépendent sont
    retirées plutôt que levées à tort : "inconnu" n'est pas "absent".
    """
    ip_serveur = _val(enreg, "id.resp_h") or _val(enreg, "id_resp_h")
    host = _val(enreg, "host")
    methode = _val(enreg, CHAMP_METHODE_CORPS)
    auth = _booleen(enreg.get(CHAMP_AUTH))

    if auth is None:
        incoherent, host_declare = verifier_incoherence_host(
            {"host": host}, ip_serveur, hotes_declares,
            politique.domaines_internes if politique else None,
            politique.noms_courts_internes if politique else False)
        return (["REBINDING_DNS"] if incoherent else []), host_declare

    # Reconstitue les en-têtes tels que mcp_common les attend. La valeur de
    # l'en-tête d'autorisation est inconnue (jamais journalisée) et inutile :
    # les règles ne testent que sa présence.
    en_tetes = {"host": host} if host else {}
    if auth:
        en_tetes["authorization"] = "(présent, valeur non journalisée)"
    ev = evaluer_requete(en_tetes, methode, ip_serveur, hotes_declares,
                         politique.domaines_internes if politique else None,
                         politique.noms_courts_internes if politique else False)
    types = ev["types_alertes"]
    # Cohérence avec la sonde PCAP : AUTH_ABSENTE et INVENTAIRE_OUTILS_EXPOSE
    # ne se lèvent que sur une vraie requête MCP JSON-RPC (méthode connue dans
    # le corps, ou en-tête Mcp-Method). Une simple ouverture de transport
    # (GET /sse, sans méthode ni en-tête MCP) reconnaît le serveur mais ne
    # permet pas de juger l'authentification du protocole. REBINDING_DNS, lui,
    # ne dépend que du Host : il reste évalué dans tous les cas.
    methode_mcp = methode in MCP_METHODS or bool(_val(enreg, "mcp_method_header"))
    if not methode_mcp:
        types = [t for t in types if t == "REBINDING_DNS"]
    return types, ev["host_declare"]


def analyser_enregistrements(enregistrements, chemin_log=None,
                             origine="zeek-http.log", politique=None):
    alertes = []
    hosts_par_serveur = {}
    resultats_serveur = {}
    frequence_par_couple = {}

    deja = set()          # évasions déjà signalées (une par motif, poste, port et serveur)
    for enreg in (e for ligne in enregistrements for e in _appels_du_lot(ligne)):
        mcp = _est_mcp(enreg)
        evasions = _evasions(enreg, mcp)
        if not mcp and not evasions:
            continue

        ip_serveur = _val(enreg, "id.resp_h") or _val(enreg, "id_resp_h")
        port_serveur = _val(enreg, "id.resp_p") or _val(enreg, "id_resp_p")
        serveur = (ip_serveur, int(port_serveur) if str(port_serveur).isdigit()
                   else port_serveur)
        client = (_val(enreg, "id.orig_h") or _val(enreg, "id_orig_h"),
                  _val(enreg, "id.orig_p") or _val(enreg, "id_orig_p"))
        methode = _val(enreg, CHAMP_METHODE_CORPS)
        code = _val(enreg, "status_code")
        ts = _iso(ts_epoch(enreg))
        for motif, precision in evasions:
            if (motif, precision, client, serveur) in deja:
                continue
            deja.add((motif, precision, client, serveur))
            alertes.append({**alerte_evasion(ts, motif, serveur, client, methode or None, precision),
                            "code_http": int(code) if str(code).isdigit() else code,
                            "resultat": resultat_reponse(code), "uid_zeek": _val(enreg, "uid"),
                            "origine": origine})
        if not mcp:
            continue
        hosts_par_serveur.setdefault(serveur, set()).add(_val(enreg, "host"))

        # Version : Zeek voit l'en-tête MCP-Protocol-Version, la méthode, et
        # (via le paquet) la version portée par le corps, qu'elle vienne d'un
        # initialize hérité ou du _meta moderne (voir docs/ZEEK.md).
        en_tetes = _en_tetes_mcp(enreg)
        rpc = {"method": methode} if methode else {}
        # Nom d'outil lu dans le corps par le paquet (option log_tool_name) :
        # on le replace dans params pour que verifier_desync compare aussi
        # Mcp-Name au corps, comme la sonde PCAP.
        nom_corps = _val(enreg, "mcp_tool_name_body")
        if nom_corps:
            rpc["params"] = {"name": nom_corps}
        # Version lue dans le corps par le paquet (initialize de l'époque
        # héritée) : la placer dans params pour que detecter_version_protocole
        # la retrouve, comme le ferait la sonde PCAP sur le corps complet.
        ver_corps = _val(enreg, "mcp_protocol_version_body")
        if ver_corps:
            rpc.setdefault("params", {})["protocolVersion"] = ver_corps
        # Version portée par le _meta du corps (révision 2026-07-28), lue par le
        # paquet : la replacer dans params._meta pour que detecter_version et
        # verifier_desync comparent en-tête et corps comme la sonde PCAP (sinon
        # le conflit de version échappait à Zeek).
        meta_ver = _val(enreg, "mcp_meta_version_body")
        if meta_ver:
            params = rpc.setdefault("params", {})
            params.setdefault("_meta", {})[META_VERSION] = meta_ver
        version = detecter_version_protocole(en_tetes, rpc)

        hotes = politique.hotes_declares(serveur[1]) if politique else None
        types, host_declare = evaluer_enregistrement(enreg, hotes, politique)
        if methode in MCP_METHODS:
            t_req = ts_epoch(enreg)
            if t_req is not None:
                frequence_par_couple.setdefault(
                    (client[0], ip_serveur, serveur[1]), []).append(t_req)

        nouvelles = []
        for t in types:
            cve, severite, detail = META_ALERTES[t]
            # 9B.1 : CVE de produit = exemple de la classe, jamais posée sur l'événement.
            alerte = {"type": t, "cve": None, "exemple_classe_cve": cve, "severite": severite,
                      "detail": detail}
            if t == "REBINDING_DNS":
                alerte["host_declare"] = host_declare
                alerte["ip_reelle"] = ip_serveur
                alerte["motif"] = motif_rebinding(host_declare)
            nouvelles.append(alerte)

        # Désynchronisation : la méthode est toujours comparable ; la version
        # en-tête/corps dès que le paquet a lu le _meta ; le nom d'outil
        # seulement si le paquet l'a lu dans le corps. Sans nom lu, on ne
        # compare PAS Mcp-Name (inconnu n'est pas différent).
        if methode:
            desaccords = [d for d in verifier_desync(en_tetes, rpc)
                          if d["entete"] in ("Mcp-Method", "MCP-Protocol-Version")
                          or nom_corps]
            if desaccords:
                resume = "; ".join(f"{d['entete']}='{d['valeur_entete']}' contre "
                                   f"corps='{d['valeur_corps']}'" for d in desaccords)
                nouvelles.append({
                    "type": "DESYNC_EN_TETE_CORPS", "cve": None,
                    "severite": "HAUTE", "desaccords": desaccords,
                    "detail": f"{resume} (source Zeek)"})

        # Outil appelé : celui que le serveur EXÉCUTE (corps) prime sur
        # l'en-tête, qui peut mentir ; en-tête en repli (corps non lu).
        outil = (nom_corps or _val(enreg, "mcp_name_header")) \
            if methode == "tools/call" else None
        for a in alertes_politique_requete(politique, serveur, client,
                                           methode or _val(enreg, "method"),
                                           version, outil, hosts_par_serveur[serveur], ts):
            nouvelles.append(a)

        for a in nouvelles:
            alerte = {
                "timestamp": ts, "source": "mcp-rachidar",
                "serveur_ip": ip_serveur, "serveur_port": serveur[1],
                "client_ip": client[0], "client_port": client[1],
                "methode": methode or _val(enreg, "method"),
                "code_http": int(code) if str(code).isdigit() else code,
                "protocole_version": version["protocole_version"],
                "epoque": version["epoque"],
                "uid_zeek": _val(enreg, "uid"), "origine": origine,
            }
            alerte.update(a)
            # Résultat (M4.1) : Zeek ne lit pas le corps des réponses, donc
            # une erreur JSON-RPC renvoyée avec un 200 reste vue ACCEPTE ici
            # (la sonde PCAP, elle, la voit). Limite documentée dans SEVERITE.md.
            alerte["resultat"] = resultat_reponse(code)
            alerte["severite"] = severite_selon_resultat(
                alerte["type"], alerte["resultat"], alerte["severite"])
            alertes.append(alerte)

        if str(code).isdigit():
            resultats_serveur.setdefault(serveur, []).append(resultat_reponse(code))

    debut_niveau_serveur = len(alertes)
    # Usurpation d'identité de serveur (M4.6).
    alertes.extend(alertes_hotes_multiples(
        hosts_par_serveur, datetime.now(timezone.utc).isoformat()))
    # Fréquence anormale : même règle que la sonde PCAP (mcp_common, M4.2).
    alertes.extend(alertes_frequence(
        frequence_par_couple,
        politique.frequence_fenetre if politique else FREQUENCE_FENETRE_DEFAUT,
        politique.frequence_seuil if politique else FREQUENCE_SEUIL_DEFAUT,
        datetime.now(timezone.utc).isoformat()))
    alertes.extend(alertes_serveurs_non_declares(
        politique, hosts_par_serveur, datetime.now(timezone.utc).isoformat()))
    for a in alertes[debut_niveau_serveur:]:
        a["resultat"] = resultat_serveur(
            resultats_serveur.get((a["serveur_ip"], a["serveur_port"]), []))
        a["severite"] = severite_selon_resultat(a["type"], a["resultat"], a["severite"])
    for a in alertes:
        ecrire_jsonl(a, chemin_log)
    return alertes, set(hosts_par_serveur)


def flux_sortants_conn(chemin_http, confirmes=None):
    """Flux (orig_h, resp_h, resp_p) depuis le conn.log voisin du http.log.

    conn.log donne l'initiateur (id.orig_h) de chaque connexion TCP : c'est ce
    qu'il faut pour repérer un serveur MCP qui ouvre une connexion sortante
    (M4.9). Renvoie [] si aucun conn.log n'est à côté."""
    conn = os.path.join(os.path.dirname(chemin_http), "conn.log")
    if not os.path.exists(conn):
        return []
    flux = []
    for e in lire_http_log(conn):   # même lecteur JSON/TSV
        orig = _val(e, "id.orig_h") or _val(e, "id_orig_h")
        resp = _val(e, "id.resp_h") or _val(e, "id_resp_h")
        port = _val(e, "id.resp_p") or _val(e, "id_resp_p")
        proto = _val(e, "proto", "tcp")
        if orig and resp and (proto == "tcp" or (proto == "udp" and sortie_udp_a_signaler(resp, port))):
            flux.append((orig, resp, port))
            # L8 : S0 et SH = aucune réponse de la destination. Le paquet a pu être forgé.
            if confirmes is not None and _val(e, "conn_state") not in ("S0", "SH"):
                confirmes.add((orig, resp, port))
    return flux


def identites_certificat(chemin_http):
    """9B.5 : IDENTITE_SERVEUR depuis le ssl.log voisin du http.log : empreinte
    du certificat du serveur (premier élément de cert_chain_fps, calculé par Zeek).

    Visible seulement en TLS 1.2 et avant : en TLS 1.3, le certificat voyage
    CHIFFRÉ et aucune sonde passive ne le voit (le champ reste vide). Renvoie []
    si aucun ssl.log n'est à côté."""
    ssl = os.path.join(os.path.dirname(chemin_http), "ssl.log")
    if not os.path.exists(ssl):
        return []
    sortie = []
    for e in lire_http_log(ssl):     # même lecteur JSON/TSV
        fps = _val(e, "cert_chain_fps", liste_ok=True)
        if isinstance(fps, str):
            fps = [x for x in fps.split(",") if x and x != "-"]
        if not fps:
            continue
        sortie.append({
            "timestamp": _iso(ts_epoch(e)), "evenement": "IDENTITE_SERVEUR",
            "serveur_ip": _val(e, "id.resp_h") or _val(e, "id_resp_h"),
            "serveur_port": _val(e, "id.resp_p") or _val(e, "id_resp_p"),
            "client_ip": _val(e, "id.orig_h") or _val(e, "id_orig_h"),
            "client_port": _val(e, "id.orig_p") or _val(e, "id_orig_p"),
            "empreinte_certificat": str(fps[0])[:16],
        })
    return sortie


def observations_sni(chemin_http):
    """9B.6 : (ts, poste, port, serveur, port, nom TLS) depuis le ssl.log voisin
    (champ server_name), pour alertes_sni_rebinding. [] sans ssl.log."""
    ssl = os.path.join(os.path.dirname(chemin_http), "ssl.log")
    if not os.path.exists(ssl):
        return []
    sortie = []
    for e in lire_http_log(ssl):
        nom = _val(e, "server_name")
        if nom:
            sortie.append((ts_epoch(e), _val(e, "id.orig_h") or _val(e, "id_orig_h"),
                           _val(e, "id.orig_p") or _val(e, "id_orig_p"),
                           _val(e, "id.resp_h") or _val(e, "id_resp_h"),
                           _val(e, "id.resp_p") or _val(e, "id_resp_p"),
                           str(nom).rstrip(".").lower()))
    return sortie


def evenements_observation(enregistrements, source, politique=None):
    """SERVEUR_OBSERVE par serveur pour une fenêtre (un fichier de journal)."""
    par_serveur = {}
    for e in enregistrements:
        if not _est_mcp(e):
            continue
        t = ts_epoch(e)
        if t is None:
            continue
        ip = _val(e, "id.resp_h") or _val(e, "id_resp_h")
        port = _val(e, "id.resp_p") or _val(e, "id_resp_p")
        port = int(port) if str(port).isdigit() else port
        en_tetes = _en_tetes_mcp(e)
        methode = _val(e, CHAMP_METHODE_CORPS)
        v = detecter_version_protocole(en_tetes, {"method": methode} if methode else {})
        info = par_serveur.setdefault((ip, port), {"ts": [], "v": set(), "ep": set(),
                                                   "hosts": set()})
        info["hosts"].add(_val(e, "host"))
        info["ts"].append(t)
        info["v"].add(v["protocole_version"])
        info["ep"].add(v["epoque"])
    return [evenement_serveur_observe(
                ip, port, min(i["ts"]), max(i["ts"]), len(i["ts"]), source,
                i["v"], i["ep"],
                **(politique.reconnaitre(ip, port, i["hosts"]) if politique else {}))
            for (ip, port), i in par_serveur.items()]


def analyser_zeek_http(chemin, chemin_log=None, politique=None,
                       depuis=None, jusqua=None, chemin_graphlog=None,
                       flux_sortants=None):
    """Analyse un http.log, ou tous les http*.log(.gz) d'un dossier.

    depuis / jusqua : dates ('AAAA-MM-JJ' ou ISO) bornant la chasse.
    """
    fichiers = trouver_journaux_http(chemin) if os.path.isdir(chemin) else [chemin]
    t_min, t_max = borne_date(depuis), borne_date(jusqua, fin=True)
    tous = []
    ecartes_sonde = 0
    for f in fichiers:
        enregs = [e for e in lire_http_log(f)
                  if (t_min is None or (ts_epoch(e) or 0) >= t_min)
                  and (t_max is None or (ts_epoch(e) or 0) <= t_max)]
        # M9.1 : requêtes de NOTRE sonde active écartées avant toute règle et du
        # graphe, mais comptées ; seulement si elles correspondent au JOURNAL de
        # la sonde (adresse, port source, instant, cible), pas à la seule adresse.
        if politique and politique.sources_sonde_active:
            n = len(enregs)
            enregs = [e for e in enregs if not politique.est_sonde_active(
                _val(e, "id.orig_h") or _val(e, "id_orig_h"),
                _val(e, "id.orig_p") or _val(e, "id_orig_p"), ts_epoch(e),
                f"{_val(e, 'id.resp_h') or _val(e, 'id_resp_h')}:"
                f"{_val(e, 'id.resp_p') or _val(e, 'id_resp_p')}")]
            ecartes_sonde += n - len(enregs)
        for evt in evenements_observation(enregs, f, politique):
            ecrire_jsonl(evt, chemin_graphlog)
        for evt in identites_certificat(f):          # 9B.5, ssl.log voisin
            ecrire_jsonl(evt, chemin_graphlog)
        tous.extend(enregs)
    if ecartes_sonde:
        ecrire_jsonl(evenement_ecartes(ecartes_sonde, politique.sources_sonde_active), chemin_graphlog)
    tous.sort(key=lambda e: ts_epoch(e) or 0)
    alertes, serveurs_vus = analyser_enregistrements(
        tous, chemin_log, politique=politique)
    # Connectivité sortante (M4.9) : via conn.log (un seul fichier) ou la
    # liste fournie. serveurs_vus est un ensemble de (ip, port).
    confirmes = None
    if flux_sortants is None and not os.path.isdir(chemin):
        confirmes = set()
        flux_sortants = flux_sortants_conn(chemin, confirmes)
    if flux_sortants:
        ip_serveurs = {ip for ip, _p in serveurs_vus}
        if politique:
            ip_serveurs |= {s["ip"] for s in politique.serveurs if s["ip"]}
        sortantes = alertes_connectivite_sortante(
            flux_sortants, ip_serveurs, politique,
            datetime.now(timezone.utc).isoformat(), confirmes=confirmes)
        for a in sortantes:
            ecrire_jsonl(a, chemin_log)
        alertes = alertes + sortantes
    # 9B.6 : nom TLS (SNI) inconnu vers un serveur déclaré (ssl.log voisin).
    if not os.path.isdir(chemin):
        sni = alertes_sni_rebinding(observations_sni(chemin), politique)
        for a in sni:
            ecrire_jsonl(a, chemin_log)
        alertes = alertes + sni
    paquet = _paquet_charge(tous)
    return {
        "fichier": chemin,
        "fichiers_lus": len(fichiers),
        "enregistrements_retenus": len(tous),
        "serveurs_mcp_vus": len(serveurs_vus),
        "requetes_sonde_active_ecartees": ecartes_sonde,
        "alertes": alertes,
        "paquet_zeek_mcp_rachidar": paquet,
        "auth_indeterminee": not paquet,
        "note": ("Contenu des réponses (outils exposés) et clientInfo non "
                 "visibles dans http.log : graphe agents/outils partiel."),
    }


def main():
    ap = argparse.ArgumentParser(
        description="MCP-RachiDAR : parser de http.log Zeek (JSON ou TSV)")
    ap.add_argument("httplog", help="Fichier http.log Zeek, ou dossier "
                    "d'archives (http*.log, http*.log.gz)")
    ap.add_argument("--logfile", "-l", default=None,
                    help="Fichier JSON Lines des alertes (meme schema que PCAP)")
    ap.add_argument("--politique", "-p", default=None,
                    help="Politique déclarative YAML (policy/mcp_autorises.yml)")
    ap.add_argument("--graphlog", "-g", default=None,
                    help="Fichier JSON Lines des événements de graphe "
                         "(SERVEUR_OBSERVE, pour l'éphémérité dans Neo4j)")
    ap.add_argument("--depuis", default=None,
                    help="Début de la chasse (AAAA-MM-JJ ou date ISO)")
    ap.add_argument("--jusqua", default=None,
                    help="Fin de la chasse, incluse (AAAA-MM-JJ ou date ISO)")
    args = ap.parse_args()

    politique = Politique.charger(args.politique) if args.politique else None
    rapport = analyser_zeek_http(args.httplog, chemin_log=args.logfile,
                                 politique=politique, depuis=args.depuis,
                                 jusqua=args.jusqua,
                                 chemin_graphlog=args.graphlog)
    print(json.dumps(rapport, indent=2, ensure_ascii=False))
    if args.logfile:
        print(f"[MCP-RachiDAR] {len(rapport['alertes'])} alerte(s) ecrite(s) "
              f"dans : {args.logfile}", file=sys.stderr)


if __name__ == "__main__":
    main()
