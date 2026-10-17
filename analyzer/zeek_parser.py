#!/usr/bin/env python3
"""
MCP-SENTINEL : lecture des journaux Zeek (http.log) pour la détection MCP.

Pourquoi : en déploiement SOC réel, Zeek est souvent déjà en place et produit
des journaux structurés en continu. Ce module lit un http.log Zeek (format
JSON ou TSV) et produit les MÊMES alertes JSON Lines que l'analyseur PCAP,
en réutilisant les règles de analyzer/mcp_common.py (source unique).

Ce que Zeek http.log permet de voir, et ce qu'il NE permet PAS :

  Visible dans http.log :
    - présence d'un serveur MCP : champ `uri` (ex. /mcp) et `method` (POST) ;
    - rebinding DNS : champ `host` comparé à l'IP serveur `id.resp_h` ;
    - absence d'authentification : UNIQUEMENT si un champ d'en-tête
      d'autorisation est journalisé (ce n'est PAS le cas par défaut dans
      Zeek ; il faut un script Zeek qui journalise cet en-tête).

  NON visible dans http.log (le corps HTTP n'y est pas) :
    - le corps JSON-RPC, donc la méthode MCP exacte (initialize, tools/list,
      tools/call). Par conséquent la classe INVENTAIRE_OUTILS_EXPOSE (qui
      exige method == tools/list) et le graphe agents/outils ne sont PAS
      dérivables de http.log seul.

Pour couvrir le corps, il faudrait un script Zeek complémentaire capturant la
charge utile MCP ; une proposition (non implémentée) est donnée dans
docs/ZEEK.md.

Usage :
  python3 analyzer/zeek_parser.py http.log --logfile logs/mcp-sentinel.log
"""

import os
import sys
import json
import argparse

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from mcp_common import (                      # noqa: E402
    AUTH_HEADERS, ecrire_jsonl,
    verifier_auth_absente, verifier_incoherence_host,
)

# Indices d'URI considérés comme révélateurs d'un endpoint MCP.
INDICES_URI_MCP = ("/mcp", "/sse", "/messages")

# Noms de champs Zeek pouvant porter une autorisation, SI un script Zeek les
# journalise (absents du http.log par défaut).
CHAMPS_AUTH_ZEEK = {"authorization", "x_api_key", "x_auth_token", "x_mcp_token",
                    "request_header_authorization"}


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
    # Zeek note les champs absents "-" en TSV
    return "" if v in ("-", None) else v


def _est_mcp(uri):
    return any(ind in uri for ind in INDICES_URI_MCP)


def _auth_journalisee(enreg):
    """Retourne (journalisee: bool, en_tetes: dict) si un champ d'auth existe."""
    presents = {}
    for champ in CHAMPS_AUTH_ZEEK:
        if champ in enreg and _val(enreg, champ):
            # ramène au nom d'en-tête canonique attendu par mcp_common
            canon = champ.replace("request_header_", "").replace("_", "-")
            presents[canon] = _val(enreg, champ)
    journalisee = any(c in enreg for c in CHAMPS_AUTH_ZEEK)
    return journalisee, presents


def analyser_zeek_http(chemin, chemin_log=None):
    enregistrements = lire_http_log(chemin)
    alertes = []
    serveurs_vus = set()

    for enreg in enregistrements:
        uri = _val(enreg, "uri")
        if not _est_mcp(uri):
            continue

        ip_serveur = _val(enreg, "id.resp_h") or _val(enreg, "id_resp_h")
        port_serveur = _val(enreg, "id.resp_p") or _val(enreg, "id_resp_p")
        methode_http = _val(enreg, "method")
        host = _val(enreg, "host")
        ts = _val(enreg, "ts")

        # Présence d'un serveur MCP (information d'inventaire, pas une alerte)
        cle = (ip_serveur, port_serveur)
        if cle not in serveurs_vus:
            serveurs_vus.add(cle)
            ecrire_jsonl({
                "timestamp": ts, "source": "mcp-sentinel-zeek",
                "evenement": "MCP_SERVEUR_VU",
                "serveur_ip": ip_serveur, "serveur_port": port_serveur,
                "methode_http": methode_http, "uri": uri,
                "detail": "Endpoint MCP observé via http.log Zeek (URI MCP)"
            }, None)  # information, pas dans le flux d'alertes

        # REBINDING_DNS : host incohérent avec l'IP serveur (visible dans Zeek)
        incoherent, host_declare = verifier_incoherence_host(
            {"host": host}, ip_serveur)
        if incoherent:
            alerte = {
                "timestamp": ts, "source": "mcp-sentinel",
                "type": "REBINDING_DNS", "cve": "CVE-2025-66414",
                "severite": "HAUTE", "serveur_ip": ip_serveur,
                "serveur_port": port_serveur, "methode": methode_http,
                "host_declare": host_declare, "ip_reelle": ip_serveur,
                "origine": "zeek-http.log",
                "detail": (f"En-tete Host '{host_declare}' incoherent avec "
                           f"l'IP serveur '{ip_serveur}' (source Zeek)")
            }
            alertes.append(alerte)
            ecrire_jsonl(alerte, chemin_log)

        # AUTH_ABSENTE : seulement si l'en-tete d'auth est journalise par Zeek
        journalisee, en_tetes_auth = _auth_journalisee(enreg)
        if journalisee:
            auth_absente, _ = verifier_auth_absente(en_tetes_auth)
            if auth_absente:
                alerte = {
                    "timestamp": ts, "source": "mcp-sentinel",
                    "type": "AUTH_ABSENTE", "cve": "CVE-2025-49596",
                    "severite": "CRITIQUE", "serveur_ip": ip_serveur,
                    "serveur_port": port_serveur, "methode": methode_http,
                    "origine": "zeek-http.log",
                    "detail": "Requete MCP sans en-tete d'autorisation (source Zeek)"
                }
                alertes.append(alerte)
                ecrire_jsonl(alerte, chemin_log)

    return {
        "fichier": chemin,
        "serveurs_mcp_vus": len(serveurs_vus),
        "alertes": alertes,
        "auth_indeterminee": not any(
            _auth_journalisee(e)[0] for e in enregistrements),
        "note": ("INVENTAIRE_OUTILS_EXPOSE et le graphe agents/outils ne sont "
                 "pas derivables de http.log (corps JSON-RPC absent)."),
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
