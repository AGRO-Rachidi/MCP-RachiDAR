#!/usr/bin/env python3
"""
MCP-SENTINEL, Analyseur d'empreinte protocolaire MCP (version officielle).

Lit un fichier PCAP, identifie les serveurs MCP et détecte les classes de
vulnérabilité documentées dans docs/REFERENCES.md :
  - CVE-2025-49596 : requête MCP acceptée sans en-tête d'authentification
  - CVE-2025-66414 : en-tête Host incohérent avec l'IP de destination
  - CVE-2026-49257 : inventaire d'outils MCP exposé sans authentification

Produit deux flux JSON Lines séparés (contrat d'interface entre couches) :
  --logfile   : alertes de sécurité (couche 3, Wazuh/Sigma)
  --graphlog  : événements agents/outils (couche 4, Neo4j)

Les constantes et fonctions de parsing/détection sont importées de
analyzer/mcp_common.py (source unique, partagée avec le parser Zeek et les
tests). Seule la lecture réseau (scapy) vit ici, en import paresseux.

Usage :
  python3 analyzer/mcp_fingerprint.py <fichier.pcap> \\
      --logfile logs/mcp-sentinel.log \\
      --graphlog logs/mcp-graph.log

Auteur : AGRO-Rachidi (MCP-SENTINEL)
"""

import sys
import json
import argparse
from datetime import datetime, timezone
from collections import defaultdict

# Briques partagées (aucune dépendance scapy).
from mcp_common import (
    MCP_METHODS, AUTH_HEADERS,
    ecrire_jsonl, extraire_payload,
    parser_requete_http, parser_reponse_http, extraire_json_rpc,
    verifier_auth_absente, verifier_incoherence_host,
    evaluer_requete, identifiant_agent,
)


def analyser_pcap(chemin_fichier, chemin_log=None, chemin_graphlog=None):
    # Import paresseux : scapy n'est requis que pour lire un PCAP réel.
    try:
        from scapy.all import rdpcap, TCP, IP
    except ImportError:
        print("[ERREUR] scapy est requis pour lire un PCAP. "
              "Installez-le : pip3 install scapy", file=sys.stderr)
        sys.exit(1)

    print(f"[MCP-SENTINEL] Lecture : {chemin_fichier}", file=sys.stderr)
    try:
        paquets = rdpcap(chemin_fichier)
    except Exception as e:
        print(f"[ERREUR] Impossible de lire le fichier : {e}", file=sys.stderr)
        sys.exit(1)
    print(f"[MCP-SENTINEL] {len(paquets)} paquets chargés", file=sys.stderr)

    serveurs_mcp = {}
    horodatages_appels = defaultdict(list)
    alertes = []

    # Mémorise, par (ip_serveur, port), le dernier agent ayant fait un
    # "initialize". Sert à attribuer les tools/call suivants au bon agent,
    # puisque tools/call ne répète pas clientInfo.
    dernier_agent_par_serveur = {}

    for paquet in paquets:
        if not (paquet.haslayer(IP) and paquet.haslayer(TCP)):
            continue

        ip_src, ip_dst = paquet[IP].src, paquet[IP].dst
        # Le couple (ip_src, port_src) identifie le flux TCP du client : il
        # répond à la question de l'analyste "qui a envoyé cette requête ?"
        # et permet de relier chaque alerte à la vérité terrain d'un jeu de
        # données étiqueté, sans dépendre de l'ordre des alertes.
        port_src, port_dst = paquet[TCP].sport, paquet[TCP].dport
        ts = float(paquet.time)
        ts_iso = datetime.fromtimestamp(ts, tz=timezone.utc).isoformat()

        payload = extraire_payload(paquet)
        if not payload:
            continue

        # ---- Cas 1 : c'est une REQUÊTE (client -> serveur) ----
        requete = parser_requete_http(payload)
        if requete:
            rpc = extraire_json_rpc(requete["corps"])
            if not rpc or rpc.get("method") not in MCP_METHODS:
                continue

            methode = rpc["method"]
            cle = (ip_dst, port_dst)

            if cle not in serveurs_mcp:
                serveurs_mcp[cle] = {
                    "ip": ip_dst, "port": port_dst,
                    "premiere_detection": ts,
                    "methodes_observees": set(),
                    "requetes_totales": 0, "requetes_sans_auth": 0,
                    "incoherences_host": [], "tools_list_sans_auth": 0,
                    "agents": set(), "outils": set()
                }
            srv = serveurs_mcp[cle]
            srv["methodes_observees"].add(methode)
            srv["requetes_totales"] += 1
            horodatages_appels[cle].append(ts)

            # Évaluation des règles via la source unique de vérité (même
            # fonction que le parser Zeek et la suite de tests).
            evaluation = evaluer_requete(requete["en_tetes"], methode, ip_dst)
            auth_absente = evaluation["auth_absente"]

            # ---- Extraction Agent depuis initialize ----
            if methode == "initialize":
                client_info = rpc.get("params", {}).get("clientInfo", {})
                agent_id = identifiant_agent(client_info, ip_src)
                srv["agents"].add(agent_id)
                dernier_agent_par_serveur[cle] = agent_id

                ecrire_jsonl({
                    "timestamp": ts_iso, "evenement": "AGENT_CONNECTE",
                    "agent_id": agent_id,
                    "agent_nom": client_info.get("name", "inconnu"),
                    "agent_version": client_info.get("version", "inconnue"),
                    "serveur_ip": ip_dst, "serveur_port": port_dst
                }, chemin_graphlog)

            # ---- Extraction appel d'outil depuis tools/call ----
            if methode == "tools/call":
                params = rpc.get("params", {})
                nom_outil = params.get("name", "outil-inconnu")
                agent_id = dernier_agent_par_serveur.get(
                    cle, f"agent-non-identifie@{ip_src}"
                )
                srv["outils"].add(nom_outil)

                ecrire_jsonl({
                    "timestamp": ts_iso, "evenement": "OUTIL_INVOQUE",
                    "agent_id": agent_id, "outil": nom_outil,
                    "arguments": params.get("arguments", {}),
                    "serveur_ip": ip_dst, "serveur_port": port_dst,
                    "authentifie": not auth_absente
                }, chemin_graphlog)

            # ---- Alertes de sécurité (pilotées par evaluer_requete) ----
            if "AUTH_ABSENTE" in evaluation["types_alertes"]:
                srv["requetes_sans_auth"] += 1
                alerte = {
                    "timestamp": ts_iso, "source": "mcp-sentinel",
                    "type": "AUTH_ABSENTE", "cve": "CVE-2025-49596",
                    "severite": "CRITIQUE", "serveur_ip": ip_dst,
                    "serveur_port": port_dst, "methode": methode,
                    "client_ip": ip_src, "client_port": port_src,
                    "detail": "Requête MCP acceptée sans en-tête Authorization"
                }
                alertes.append(alerte)
                ecrire_jsonl(alerte, chemin_log)

            valeur_host = evaluation["host_declare"]
            if "REBINDING_DNS" in evaluation["types_alertes"]:
                srv["incoherences_host"].append(valeur_host)
                alerte = {
                    "timestamp": ts_iso, "source": "mcp-sentinel",
                    "type": "REBINDING_DNS", "cve": "CVE-2025-66414",
                    "severite": "HAUTE", "serveur_ip": ip_dst,
                    "serveur_port": port_dst, "methode": methode,
                    "client_ip": ip_src, "client_port": port_src,
                    "host_declare": valeur_host, "ip_reelle": ip_dst,
                    "detail": (f"En-tête Host '{valeur_host}' incohérent "
                               f"avec l'IP de destination '{ip_dst}'")
                }
                alertes.append(alerte)
                ecrire_jsonl(alerte, chemin_log)

            if "INVENTAIRE_OUTILS_EXPOSE" in evaluation["types_alertes"]:
                srv["tools_list_sans_auth"] += 1
                alerte = {
                    "timestamp": ts_iso, "source": "mcp-sentinel",
                    "type": "INVENTAIRE_OUTILS_EXPOSE", "cve": "CVE-2026-49257",
                    "severite": "CRITIQUE", "serveur_ip": ip_dst,
                    "serveur_port": port_dst, "methode": "tools/list",
                    "client_ip": ip_src, "client_port": port_src,
                    "detail": ("Inventaire des outils MCP accessible sans "
                               "authentification, confused deputy potentiel")
                }
                alertes.append(alerte)
                ecrire_jsonl(alerte, chemin_log)

            continue

        # ---- Cas 2 : c'est une RÉPONSE (serveur -> client) ----
        # On lit les réponses pour extraire la liste complète des outils
        # depuis les réponses à tools/list.
        reponse = parser_reponse_http(payload)
        if reponse:
            rpc = extraire_json_rpc(reponse["corps"])
            if not rpc:
                continue

            resultat = rpc.get("result", {})
            tools = resultat.get("tools")
            if tools:
                # Ici, port_dst est le port du CLIENT (la réponse part du
                # serveur), donc on utilise ip_src (le serveur qui répond)
                # et on retrouve son port depuis la source du paquet.
                port_serveur = paquet[TCP].sport
                cle = (ip_src, port_serveur)

                for outil in tools:
                    ecrire_jsonl({
                        "timestamp": ts_iso, "evenement": "OUTIL_EXPOSE",
                        "outil": outil.get("name", "sans-nom"),
                        "description": outil.get("description", ""),
                        "serveur_ip": ip_src, "serveur_port": port_serveur
                    }, chemin_graphlog)

                    if cle in serveurs_mcp:
                        serveurs_mcp[cle]["outils"].add(
                            outil.get("name", "sans-nom"))

    # ---- Alerte fréquence anormale ----
    FENETRE_SECONDES, SEUIL_APPELS = 10, 8
    for cle, ts_list in horodatages_appels.items():
        ts_list.sort()
        for i, t in enumerate(ts_list):
            nb = sum(1 for t2 in ts_list[i:] if t2 - t <= FENETRE_SECONDES)
            if nb >= SEUIL_APPELS:
                alerte = {
                    "timestamp": datetime.now(timezone.utc).isoformat(),
                    "source": "mcp-sentinel", "type": "FREQUENCE_ANORMALE",
                    "cve": None, "severite": "MOYENNE",
                    "serveur_ip": cle[0], "serveur_port": cle[1],
                    "nb_appels": nb, "fenetre_secondes": FENETRE_SECONDES,
                    "detail": (f"{nb} appels MCP en {FENETRE_SECONDES}s "
                               "- comportement automatisé suspect")
                }
                alertes.append(alerte)
                ecrire_jsonl(alerte, chemin_log)
                break

    rapport = {
        "genere_le": datetime.now(timezone.utc).isoformat(),
        "version": "3.0",
        "fichier_pcap": chemin_fichier,
        "fichier_log": chemin_log,
        "fichier_graphlog": chemin_graphlog,
        "resume": {
            "serveurs_mcp_detectes": len(serveurs_mcp),
            "alertes_totales": len(alertes),
            "critique": sum(1 for a in alertes if a["severite"] == "CRITIQUE"),
            "haute": sum(1 for a in alertes if a["severite"] == "HAUTE"),
            "moyenne": sum(1 for a in alertes if a["severite"] == "MOYENNE")
        },
        "serveurs_mcp": [
            {
                "ip": v["ip"], "port": v["port"],
                "methodes_observees": sorted(v["methodes_observees"]),
                "requetes_totales": v["requetes_totales"],
                "requetes_sans_auth": v["requetes_sans_auth"],
                "incoherences_host": v["incoherences_host"],
                "tools_list_sans_auth": v["tools_list_sans_auth"],
                "agents_observes": sorted(v["agents"]),
                "outils_observes": sorted(v["outils"])
            }
            for v in serveurs_mcp.values()
        ],
        "alertes": alertes
    }
    return rapport


def main():
    parser = argparse.ArgumentParser(
        description="MCP-SENTINEL : analyseur d'empreinte protocolaire MCP "
                    "(sécurité + graphe agents/outils)")
    parser.add_argument("pcap", help="Chemin vers le fichier PCAP à analyser")
    parser.add_argument("--output", "-o", default=None,
                        help="Fichier de sortie JSON complet")
    parser.add_argument("--logfile", "-l", default=None,
                        help="Fichier JSON Lines des alertes de sécurité (Wazuh)")
    parser.add_argument("--graphlog", "-g", default=None,
                        help="Fichier JSON Lines des événements de graphe "
                             "agents/outils (Neo4j)")
    args = parser.parse_args()

    rapport = analyser_pcap(args.pcap, chemin_log=args.logfile,
                            chemin_graphlog=args.graphlog)
    sortie = json.dumps(rapport, indent=2, ensure_ascii=False)

    if args.output:
        with open(args.output, "w", encoding="utf-8") as f:
            f.write(sortie)
        print(f"[MCP-SENTINEL] Rapport JSON écrit dans : {args.output}",
              file=sys.stderr)
    else:
        print(sortie)

    if args.logfile:
        nb = rapport["resume"]["alertes_totales"]
        print(f"[MCP-SENTINEL] {nb} alerte(s) de sécurité écrite(s) dans : "
              f"{args.logfile}", file=sys.stderr)
    if args.graphlog:
        print(f"[MCP-SENTINEL] Événements de graphe écrits dans : "
              f"{args.graphlog}", file=sys.stderr)


if __name__ == "__main__":
    main()
