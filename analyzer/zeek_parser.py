#!/usr/bin/env python3
"""
MCP-SENTINEL : lecture des journaux Zeek (http.log) pour la détection MCP.

Pourquoi : en déploiement SOC réel, Zeek est souvent déjà en place et produit
des journaux structurés en continu. Ce module lit un http.log Zeek (format
JSON ou TSV) et produit les MÊMES alertes JSON Lines que l'analyseur PCAP,
en réutilisant les règles de analyzer/mcp_common.py (source unique).

Deux niveaux de visibilité, selon que le paquet Zeek du projet
(zeek-mcp-sentinel/) est chargé ou non :

  http.log standard (sans le paquet) :
    - présence d'un serveur MCP : champ `uri` (ex. /mcp) ;
    - rebinding DNS : champ `host` comparé à l'IP serveur `id.resp_h` ;
    - PAS d'authentification ni de méthode MCP (ni en-têtes, ni corps).

  http.log enrichi par zeek-mcp-sentinel :
    - `auth_present` : présence d'un en-tête d'authentification (jamais sa
      valeur) -> AUTH_ABSENTE devient décidable ;
    - `mcp_method_body` : méthode JSON-RPC lue au début du corps
      -> INVENTAIRE_OUTILS_EXPOSE devient décidable ;
    - `mcp_method_header`, `mcp_name_header`, `mcp_protocol_version` :
      en-têtes de la révision 2026-07-28 du protocole.

Ce qui reste invisible même avec le paquet : le contenu des réponses (liste
des outils exposés) et clientInfo, donc le graphe agents/outils complet.

Usage :
  python3 analyzer/zeek_parser.py http.log --logfile logs/mcp-sentinel.log
"""

import os
import sys
import json
import argparse

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from mcp_common import (                      # noqa: E402
    MCP_METHODS, ecrire_jsonl, evaluer_requete, verifier_incoherence_host,
)

# Indices d'URI considérés comme révélateurs d'un endpoint MCP.
INDICES_URI_MCP = ("/mcp", "/sse", "/messages")

# Colonnes ajoutées par le paquet zeek-mcp-sentinel. Leur présence dans une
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
    """Retourne une liste de dicts normalisés depuis un http.log JSON ou TSV."""
    with open(chemin, encoding="utf-8") as f:
        contenu = list(_lignes_utiles(f))
    if not contenu:
        return []
    # JSON : chaque ligne est un objet JSON (LogAscii::use_json=T)
    if contenu[0].lstrip().startswith("{"):
        return [json.loads(l) for l in contenu]
    # Sinon TSV avec en-têtes #fields / #types
    return _lire_tsv(contenu)


def _lire_tsv(lignes):
    champs, sep = None, "\t"
    enregistrements = []
    for ligne in lignes:
        if ligne.startswith("#separator"):
            val = ligne.split(" ", 1)[1].strip()
            sep = val.replace("\\x09", "\t")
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


def _val(enreg, cle, defaut=""):
    v = enreg.get(cle, defaut)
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


def _est_mcp(enreg):
    """Requête MCP si l'URI l'indique OU si le paquet a lu une méthode MCP.

    Le second critère compte : un serveur MCP peut être exposé sur une URI
    quelconque (par exemple /api/v1), seule la méthode JSON-RPC le trahit.
    """
    uri = _val(enreg, "uri")
    if any(ind in uri for ind in INDICES_URI_MCP):
        return True
    return _val(enreg, CHAMP_METHODE_CORPS) in MCP_METHODS


def _paquet_charge(enregistrements):
    return any(CHAMP_AUTH in e for e in enregistrements)


def evaluer_enregistrement(enreg):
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
        incoherent, host_declare = verifier_incoherence_host({"host": host}, ip_serveur)
        return (["REBINDING_DNS"] if incoherent else []), host_declare

    # Reconstitue les en-têtes tels que mcp_common les attend. La valeur de
    # l'en-tête d'autorisation est inconnue (jamais journalisée) et inutile :
    # les règles ne testent que sa présence.
    en_tetes = {"host": host} if host else {}
    if auth:
        en_tetes["authorization"] = "(présent, valeur non journalisée)"
    ev = evaluer_requete(en_tetes, methode, ip_serveur)
    return ev["types_alertes"], ev["host_declare"]


def analyser_enregistrements(enregistrements, chemin_log=None, origine="zeek-http.log"):
    alertes = []
    serveurs_vus = set()

    for enreg in enregistrements:
        if not _est_mcp(enreg):
            continue

        ip_serveur = _val(enreg, "id.resp_h") or _val(enreg, "id_resp_h")
        port_serveur = _val(enreg, "id.resp_p") or _val(enreg, "id_resp_p")
        serveurs_vus.add((ip_serveur, str(port_serveur)))

        types, host_declare = evaluer_enregistrement(enreg)
        for t in types:
            cve, severite, detail = META_ALERTES[t]
            alerte = {
                "timestamp": _val(enreg, "ts"), "source": "mcp-sentinel",
                "type": t, "cve": cve, "severite": severite,
                "serveur_ip": ip_serveur, "serveur_port": port_serveur,
                "client_ip": _val(enreg, "id.orig_h") or _val(enreg, "id_orig_h"),
                "client_port": _val(enreg, "id.orig_p") or _val(enreg, "id_orig_p"),
                "methode": _val(enreg, CHAMP_METHODE_CORPS) or _val(enreg, "method"),
                "code_http": _val(enreg, "status_code"),
                "uid_zeek": _val(enreg, "uid"),
                "origine": origine, "detail": detail,
            }
            if t == "REBINDING_DNS":
                alerte["host_declare"] = host_declare
                alerte["ip_reelle"] = ip_serveur
            alertes.append(alerte)
            ecrire_jsonl(alerte, chemin_log)

    return alertes, serveurs_vus


def analyser_zeek_http(chemin, chemin_log=None):
    enregistrements = lire_http_log(chemin)
    alertes, serveurs_vus = analyser_enregistrements(enregistrements, chemin_log)
    paquet = _paquet_charge(enregistrements)
    return {
        "fichier": chemin,
        "serveurs_mcp_vus": len(serveurs_vus),
        "alertes": alertes,
        "paquet_zeek_mcp_sentinel": paquet,
        "auth_indeterminee": not paquet,
        "note": ("Contenu des réponses (outils exposés) et clientInfo non "
                 "visibles dans http.log : graphe agents/outils partiel."),
    }


def main():
    ap = argparse.ArgumentParser(
        description="MCP-SENTINEL : parser de http.log Zeek (JSON ou TSV)")
    ap.add_argument("httplog", help="Chemin du fichier http.log Zeek")
    ap.add_argument("--logfile", "-l", default=None,
                    help="Fichier JSON Lines des alertes (meme schema que PCAP)")
    args = ap.parse_args()

    rapport = analyser_zeek_http(args.httplog, chemin_log=args.logfile)
    print(json.dumps(rapport, indent=2, ensure_ascii=False))
    if args.logfile:
        print(f"[MCP-SENTINEL] {len(rapport['alertes'])} alerte(s) ecrite(s) "
              f"dans : {args.logfile}", file=sys.stderr)


if __name__ == "__main__":
    main()
