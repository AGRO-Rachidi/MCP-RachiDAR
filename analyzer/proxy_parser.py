#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
MCP-SENTINEL : troisième sonde, les journaux d'un PROXY INVERSE (M8.2).

POURQUOI. Sans déchiffrement, le TLS rend les deux autres sondes aveugles au
contenu (objection 1). Un proxy inverse qui TERMINE le TLS voit la requête en
clair. La révision 2026-07-28 de MCP recopie la méthode et le nom d'outil dans
des EN-TÊTES (Mcp-Method, Mcp-Name, MCP-Protocol-Version) : le proxy peut les
journaliser sans lire le corps (proxy/nginx/nginx.conf, docs/DEPLOIEMENT_PROXY.md).
Ce module lit ce journal et applique les MÊMES règles que les autres sondes, en
appelant les fonctions de mcp_common.py et politique.py, sans les modifier.

CE QUE LE PROXY VOIT (journal minimal, une ligne JSON par requête) :
  - Host, chemin, code HTTP, adresse du serveur en amont ;
  - la PRÉSENCE d'un en-tête d'authentification (jamais sa valeur) ;
  - les en-têtes Mcp-Method, Mcp-Name, MCP-Protocol-Version.

CE QU'IL NE VOIT PAS (pas de corps) :
  - à l'époque HÉRITÉE, la méthode JSON-RPC n'est que dans le corps : sans elle,
    AUTH_ABSENTE et INVENTAIRE_OUTILS_EXPOSE ne sont PAS levées (même garde que
    la sonde Zeek sans méthode : « inconnu » n'est pas « absent ») ;
  - la DÉSYNCHRONISATION en-tête/corps est indétectable (il faudrait le corps) :
    ce module ne lève jamais DESYNC_EN_TETE_CORPS ;
  - le nom d'outil réellement exécuté : on se fie à Mcp-Name, qui peut mentir.

Usage : python3 analyzer/proxy_parser.py <mcp_access.log> [-p politique.yml] [-l alertes.jsonl]
"""
import argparse
import json
import os
import sys
from datetime import datetime, timezone

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from mcp_common import (                      # noqa: E402
    charger_json,
    MCP_METHODS, ecrire_jsonl, evaluer_requete, detecter_version_protocole,
    resultat_reponse, severite_selon_resultat, resultat_serveur,
    motif_rebinding, alertes_frequence, FREQUENCE_FENETRE_DEFAUT,
    FREQUENCE_SEUIL_DEFAUT, alertes_hotes_multiples,
)
from politique import (                       # noqa: E402
    Politique, alertes_politique_requete, alertes_serveurs_non_declares,
)

# Mêmes endpoints MCP que la sonde Zeek (zeek_parser.INDICES_URI_MCP).
INDICES_URI_MCP = ("/mcp", "/sse", "/messages")

META_ALERTES = {
    "AUTH_ABSENTE": ("CVE-2025-49596", "CRITIQUE",
                     "Requête MCP sans en-tête d'authentification (source proxy)"),
    "REBINDING_DNS": ("CVE-2025-66414", "HAUTE",
                      "En-tête Host incohérent avec le serveur (source proxy)"),
    "INVENTAIRE_OUTILS_EXPOSE": ("CVE-2026-49257", "CRITIQUE",
                                 "Inventaire des outils MCP demandé sans "
                                 "authentification (source proxy)"),
}


def lire_journal(chemin):
    """Lignes JSON du journal du proxy ; une ligne illisible est ignorée."""
    # M10.4 : une ligne JSON valide mais qui n'est pas un objet (« null », « 3 ») ou
    # piégée (imbrication profonde) est ignorée et COMPTÉE, jamais fatale.
    enregistrements, ignorees = [], 0
    with open(chemin, encoding="utf-8", errors="replace") as f:
        for ligne in f:
            ligne = ligne.strip()
            if not ligne:
                continue
            d = charger_json(ligne)
            if isinstance(d, dict):
                enregistrements.append(d)
            else:
                ignorees += 1
    if ignorees:
        print(f"[AVERTISSEMENT] {chemin} : {ignorees} ligne(s) illisible(s) ignorée(s)",
              file=sys.stderr)
    return enregistrements


def _chemin_uri(uri):
    chemin = (uri or "").split("?", 1)[0].split("#", 1)[0]
    if len(chemin) > 1:
        chemin = chemin.rstrip("/")
    return chemin or "/"


def _serveur(enreg):
    """(ip, port) du serveur MCP EN AMONT : c'est lui que la politique décrit,
    pas le proxy. nginx écrit "ip:port", ou une liste si plusieurs essais :
    on garde le dernier, celui qui a répondu."""
    amont = (enreg.get("upstream_addr") or "").split(",")[-1].strip()
    if ":" not in amont:
        return None
    ip, _, port = amont.rpartition(":")
    return ip, int(port) if port.isdigit() else port


def _ecouteur(enreg):
    """(ip, port) de l'écouteur du PROXY ($server_addr:$server_port), journalisé
    depuis M9.0. Sert de repli quand le proxy a traité la requête lui-même, sans
    la transmettre (ex. Host inconnu refusé par 421) : c'est l'adresse
    réellement contactée par le client."""
    ip, port = enreg.get("server_addr") or "", str(enreg.get("server_port") or "")
    if not ip:
        return None
    return ip, int(port) if port.isdigit() else port


def _code(enreg):
    """Code de la réponse du serveur en amont, sinon celui du proxy."""
    code = (enreg.get("upstream_status") or "").split(",")[-1].strip()
    if not code.isdigit():
        code = str(enreg.get("status") or "")
    return int(code) if code.isdigit() else code


def _methode(enreg):
    m = enreg.get("mcp_method_header") or ""
    return m if m in MCP_METHODS else ""


def est_mcp(enreg):
    """Requête MCP si le chemin EST un endpoint MCP, ou si l'en-tête Mcp-Method
    porte une méthode MCP (serveur exposé sur une autre URI)."""
    return (_chemin_uri(enreg.get("uri")) in INDICES_URI_MCP
            or bool(_methode(enreg)))


def _auth_presente(valeur):
    """Présence d'un en-tête d'authentification. nginx écrit un booléen JSON
    (true/false) ; Envoy écrit une CHAÎNE ("true"/"false"), car la commande
    %CEL(...)% de son journal JSON sort du texte. Avant M9.0d, seul le booléen
    était reconnu : un client authentifié derrière Envoy déclenchait à tort
    AUTH_ABSENTE (faux positif mesuré, score A). Toute autre valeur = absent
    (choix prudent : mieux vaut une alerte de trop qu'un trou silencieux)."""
    if valeur is True:
        return True
    return isinstance(valeur, str) and valeur.strip().lower() == "true"


def _en_tetes(enreg):
    """En-têtes au format attendu par mcp_common. La valeur d'autorisation est
    inconnue (jamais journalisée) et inutile : les règles testent la présence."""
    en_tetes = {}
    if enreg.get("host"):
        en_tetes["host"] = enreg["host"]
    for champ, nom in (("mcp_method_header", "mcp-method"),
                       ("mcp_name_header", "mcp-name"),
                       ("mcp_protocol_version", "mcp-protocol-version")):
        if enreg.get(champ):
            en_tetes[nom] = enreg[champ]
    if _auth_presente(enreg.get("auth_present")):
        en_tetes["authorization"] = "(présent, valeur non journalisée)"
    return en_tetes


def _iso(ts):
    try:
        return datetime.fromtimestamp(float(ts), tz=timezone.utc).isoformat()
    except (TypeError, ValueError):
        return ""


def analyser_journal_proxy(chemin, chemin_log=None, politique=None,
                           origine="proxy-nginx"):
    """Alertes MCP d'un journal de proxy, mêmes règles que les autres sondes."""
    alertes = []
    hosts_par_serveur = {}
    resultats_serveur = {}
    frequence_par_couple = {}

    ecartes_sonde = 0
    for enreg in lire_journal(chemin):
        if not est_mcp(enreg):
            continue
        # M9.1 : requêtes de NOTRE sonde active écartées, mais comptées, si elles
        # correspondent au JOURNAL de la sonde (cible = écouteur du proxy).
        ecouteur = (f"{enreg['server_addr']}:{enreg['server_port']}"
                    if enreg.get("server_addr") else None)
        if politique and politique.est_sonde_active(
                enreg.get("client_ip"), enreg.get("client_port"), enreg.get("ts"), ecouteur):
            ecartes_sonde += 1
            continue
        serveur = _serveur(enreg)
        # Requête refusée par le proxy lui-même, jamais transmise (M9.0) : avant,
        # elle était ignorée et une tentative de rebinding BLOQUÉE devenait
        # invisible. On la rattache à l'écouteur du proxy, et on n'y applique
        # que REBINDING_DNS : les autres règles jugent un serveur MCP, qui n'a
        # jamais reçu cette requête. Elle reste hors des agrégats de serveur.
        refusee = serveur is None
        if refusee:
            serveur = _ecouteur(enreg)
            if serveur is None:
                continue
        client = (enreg.get("client_ip", ""), enreg.get("client_port", ""))
        host = enreg.get("host", "")
        if not refusee:
            hosts_par_serveur.setdefault(serveur, set()).add(host)
        methode = _methode(enreg)
        code = _code(enreg)
        ts = _iso(enreg.get("ts"))
        en_tetes = _en_tetes(enreg)
        # Version : seul l'en-tête est visible (pas de _meta ni d'initialize).
        version = detecter_version_protocole(en_tetes, {"method": methode} if methode else {})

        hotes = politique.hotes_declares(serveur[1]) if politique else None
        ev = evaluer_requete(en_tetes, methode, serveur[0], hotes,
                             politique.domaines_internes if politique else None,
                             politique.noms_courts_internes if politique else False)
        types = ev["types_alertes"]
        # Même garde que la sonde Zeek : sans méthode MCP connue (époque
        # héritée, méthode dans le corps), on ne juge pas l'authentification
        # du protocole ; seul REBINDING_DNS, qui ne dépend que du Host, reste.
        if not methode or refusee:
            types = [t for t in types if t == "REBINDING_DNS"]
        if methode and not refusee:
            t_req = enreg.get("ts")
            if t_req is not None:
                frequence_par_couple.setdefault(
                    (client[0], serveur[0], serveur[1]), []).append(float(t_req))

        nouvelles = []
        for t in types:
            cve, severite, detail = META_ALERTES[t]
            # 9B.1 : CVE de produit = exemple de la classe, jamais posée sur l'événement.
            alerte = {"type": t, "cve": None, "exemple_classe_cve": cve, "severite": severite,
                      "detail": detail}
            if t == "REBINDING_DNS":
                alerte["host_declare"] = ev["host_declare"]
                alerte["ip_reelle"] = serveur[0]
                alerte["motif"] = motif_rebinding(ev["host_declare"])
            nouvelles.append(alerte)

        # Outil appelé : on ne voit que l'en-tête Mcp-Name (le corps, qui fait
        # foi pour le serveur, est invisible ici).
        outil = (enreg.get("mcp_name_header") or None) if methode == "tools/call" else None
        if not refusee:
            nouvelles.extend(alertes_politique_requete(
                politique, serveur, client, methode or enreg.get("method", ""),
                version, outil, hosts_par_serveur[serveur], ts))

        for a in nouvelles:
            alerte = {
                "timestamp": ts, "source": "mcp-sentinel",
                "serveur_ip": serveur[0], "serveur_port": serveur[1],
                "client_ip": client[0], "client_port": client[1],
                "methode": methode or enreg.get("method", ""),
                "code_http": code,
                "protocole_version": version["protocole_version"],
                "epoque": version["epoque"],
                "origine": origine,
            }
            if refusee:
                alerte["refusee_par_proxy"] = True
            alerte.update(a)
            alerte["resultat"] = resultat_reponse(code)
            alerte["severite"] = severite_selon_resultat(
                alerte["type"], alerte["resultat"], alerte["severite"])
            alertes.append(alerte)

        if isinstance(code, int) and not refusee:
            resultats_serveur.setdefault(serveur, []).append(resultat_reponse(code))

    debut_niveau_serveur = len(alertes)
    maintenant = datetime.now(timezone.utc).isoformat()
    alertes.extend(alertes_hotes_multiples(hosts_par_serveur, maintenant))
    alertes.extend(alertes_frequence(
        frequence_par_couple,
        politique.frequence_fenetre if politique else FREQUENCE_FENETRE_DEFAUT,
        politique.frequence_seuil if politique else FREQUENCE_SEUIL_DEFAUT,
        maintenant))
    alertes.extend(alertes_serveurs_non_declares(politique, hosts_par_serveur, maintenant))
    for a in alertes[debut_niveau_serveur:]:
        a["resultat"] = resultat_serveur(
            resultats_serveur.get((a["serveur_ip"], a["serveur_port"]), []))
        a["severite"] = severite_selon_resultat(a["type"], a["resultat"], a["severite"])
    for a in alertes:
        ecrire_jsonl(a, chemin_log)
    if ecartes_sonde:
        print(f"{ecartes_sonde} requête(s) de la sonde active écartée(s) "
              "(adresses_source de la politique)", file=sys.stderr)
    return alertes


def main():
    ap = argparse.ArgumentParser(description="Alertes MCP depuis un journal de proxy inverse")
    ap.add_argument("journal", help="journal JSON du proxy (une ligne par requête)")
    ap.add_argument("-p", "--politique", help="politique déclarative (YAML)")
    ap.add_argument("-l", "--log", help="fichier JSONL où écrire les alertes")
    # Le format de journal est commun à nginx et Envoy (M9.0d) : seul le champ
    # origine des alertes dit d'où elles viennent, pour la traçabilité.
    ap.add_argument("--origine", default="proxy-nginx",
                    help="étiquette des alertes (proxy-nginx, proxy-envoy...)")
    args = ap.parse_args()
    politique = Politique.charger(args.politique) if args.politique else None
    alertes = analyser_journal_proxy(args.journal, chemin_log=args.log,
                                     politique=politique, origine=args.origine)
    for a in alertes:
        print(f"{a['type']:34} {a.get('serveur_ip')}:{a.get('serveur_port')} "
              f"{a.get('methode', '')} -> {a.get('resultat')} ({a.get('severite')})")
    print(f"{len(alertes)} alerte(s)", file=sys.stderr)


if __name__ == "__main__":
    main()
