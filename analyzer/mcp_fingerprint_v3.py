#!/usr/bin/env python3
"""
MCP-SENTINEL — Module d'empreinte protocolaire v3 (section 3.3 du mémoire)

Nouveautés v3 par rapport à v2 :
- Extraction de l'identité de l'agent depuis les messages "initialize"
  (champ clientInfo : name, version)
- Extraction de la liste complète des outils depuis les réponses
  à "tools/list" (nom, description de chaque outil)
- Extraction des appels d'outils réels depuis "tools/call"
  (quel agent a appelé quel outil, avec quels arguments)
- Ces données enrichies sont écrites dans un second fichier
  (--graphlog) au format JSON Lines, structuré pour le peuplement
  Neo4j des noeuds Agent et Tool et des relations INVOKES/RUNS_ON

Le fichier --logfile (alertes de sécurité) et --graphlog (structure
du graphe) sont volontairement séparés : le premier sert à la couche 3
(Wazuh/Sigma), le second sert à la couche 4 (Neo4j). Cette séparation
respecte l'architecture en couches du mémoire (chaque couche a un
contrat d'interface clair avec la suivante).

Usage :
  python3 mcp_fingerprint_v3.py <fichier.pcap> \\
      --logfile logs/mcp-sentinel.log \\
      --graphlog logs/mcp-graph.log

Auteur : AGRO-Rachidi (MCP-SENTINEL, ENSGMM/UNSTIM)
"""

import json
import sys
import argparse
from datetime import datetime, timezone
from collections import defaultdict

# Note : scapy n'est volontairement PAS importé ici, mais à l'intérieur de
# analyser_pcap(). Cela permet d'importer les fonctions de détection pures
# (verifier_auth_absente, verifier_incoherence_host, parser_requete_http,
# extraire_json_rpc...) depuis la suite de tests et le module TLS SANS
# dépendre de scapy ni d'une capture réseau. Seule la lecture de PCAP a
# réellement besoin de scapy.


# ---------------------------------------------------------------------------
# Constantes
# ---------------------------------------------------------------------------

MCP_METHODS = {
    "initialize",
    "tools/list",
    "tools/call",
    "resources/list",
    "prompts/list",
    "notifications/initialized",
    "ping"
}

AUTH_HEADERS = {"authorization", "x-api-key", "x-auth-token", "x-mcp-token"}


# ---------------------------------------------------------------------------
# Écriture dans les fichiers de log
# ---------------------------------------------------------------------------

def ecrire_jsonl(objet, chemin_fichier):
    """
    Écrit un objet au format JSON Lines (une ligne, un objet JSON complet).
    Utilisée à la fois pour le fichier d'alertes et le fichier de graphe.
    """
    if not chemin_fichier:
        return
    try:
        with open(chemin_fichier, "a", encoding="utf-8") as f:
            f.write(json.dumps(objet, ensure_ascii=False) + "\n")
    except Exception as e:
        print(f"[AVERTISSEMENT] Écriture impossible dans {chemin_fichier} : {e}",
              file=sys.stderr)


# ---------------------------------------------------------------------------
# Fonctions d'extraction du trafic réseau
# ---------------------------------------------------------------------------

def extraire_payload(paquet):
    # haslayer/getlayer acceptent le nom de couche en chaîne : on évite
    # ainsi de dépendre du symbole Raw importé au niveau module.
    if paquet.haslayer("Raw"):
        try:
            return paquet.getlayer("Raw").load.decode("utf-8", errors="ignore")
        except Exception:
            return ""
    return ""


def parser_requete_http(payload):
    """
    Retourne un dict avec methode_http, chemin, en_tetes, corps
    SI le payload est une requête HTTP (GET/POST...).
    Retourne None si c'est une réponse HTTP ou autre chose.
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
    """
    NOUVEAU EN V3 : parse une réponse HTTP (celle qui commence par "HTTP/1.1 ...").
    On en a besoin pour lire le corps des réponses à tools/list, qui contient
    la liste des outils — cette information n'est jamais dans la requête,
    seulement dans la réponse du serveur.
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


# ---------------------------------------------------------------------------
# Extraction du contenu JSON-RPC (gère JSON pur et SSE)
# ---------------------------------------------------------------------------

def extraire_json_rpc(corps):
    """
    Retourne le dict JSON-RPC complet (pas seulement la méthode), qu'il
    soit en JSON pur ou en SSE. C'est plus riche que la v2 : on a besoin
    d'accéder à "params" et "result", pas seulement à "method".
    """
    if not corps:
        return None
    try:
        data = json.loads(corps)
        if data.get("jsonrpc") == "2.0":
            return data
    except (json.JSONDecodeError, AttributeError):
        pass
    for ligne in corps.split("\n"):
        ligne = ligne.strip()
        if ligne.startswith("data:"):
            try:
                data = json.loads(ligne[5:].strip())
                if data.get("jsonrpc") == "2.0":
                    return data
            except Exception:
                pass
    return None


# ---------------------------------------------------------------------------
# Détections de vulnérabilités (identiques v1/v2)
# ---------------------------------------------------------------------------

def verifier_auth_absente(en_tetes):
    presents = [h for h in AUTH_HEADERS if h in en_tetes]
    return len(presents) == 0, presents


def verifier_incoherence_host(en_tetes, ip_destination):
    host = en_tetes.get("host", "")
    if not host:
        return False, ""
    nom_hote = host.split(":")[0]
    hotes_legit = {"localhost", "127.0.0.1", ip_destination}
    return nom_hote not in hotes_legit, nom_hote


def evaluer_requete(en_tetes, methode, ip_destination):
    """
    Source unique de vérité des règles de détection côté requête.

    À partir des en-têtes HTTP, de la méthode MCP et de l'IP de destination,
    retourne un dict décrivant quelles classes de vulnérabilité sont levées.
    analyser_pcap() (chemin PCAP réel) ET la suite de tests / le calcul de
    métriques (tests/) appellent cette même fonction : il n'existe donc
    aucune divergence possible entre la logique exécutée en production et
    celle qui est mesurée. C'est la réponse directe à l'autocritique
    « 30 paquets, pas de métriques de faux positifs » : le corpus étiqueté
    de tests/ évalue exactement ce code-ci.

    types_alertes : liste des types d'alerte déclenchés (vide = trafic jugé
    sain par les règles actuelles).
    """
    auth_absente, entetes_auth = verifier_auth_absente(en_tetes)
    incoherent, host_declare = verifier_incoherence_host(en_tetes, ip_destination)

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
        "types_alertes": types_alertes,
    }


# ---------------------------------------------------------------------------
# Identifiant d'agent — NOUVEAU EN V3
# ---------------------------------------------------------------------------

def identifiant_agent(client_info, ip_source):
    """
    Construit un identifiant unique et lisible pour un agent.

    Un agent MCP s'identifie via clientInfo dans le message initialize :
    {"name": "test", "version": "1.0"}

    Si clientInfo est absent (agent qui n'a pas suivi la spec, ou requête
    tronquée dans notre capture), on retombe sur l'IP source comme
    identifiant de secours — imparfait mais mieux que de tout perdre.
    """
    if client_info and client_info.get("name"):
        nom = client_info["name"]
        version = client_info.get("version", "inconnue")
        return f"{nom}@{version}"
    return f"agent-non-identifie@{ip_source}"


# ---------------------------------------------------------------------------
# Analyse principale
# ---------------------------------------------------------------------------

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

    # NOUVEAU EN V3 : mémorise, par (ip_serveur, port), le dernier agent
    # ayant fait un "initialize". Sert à attribuer les tools/call suivants
    # au bon agent, puisque tools/call ne répète pas clientInfo.
    dernier_agent_par_serveur = {}

    for paquet in paquets:
        if not (paquet.haslayer(IP) and paquet.haslayer(TCP)):
            continue

        ip_src, ip_dst = paquet[IP].src, paquet[IP].dst
        port_dst = paquet[TCP].dport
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

            # Évaluation des règles de détection via la source unique de
            # vérité (même fonction que la suite de tests tests/).
            evaluation = evaluer_requete(requete["en_tetes"], methode, ip_dst)
            auth_absente = evaluation["auth_absente"]

            # ---- NOUVEAU V3 : extraction Agent depuis initialize ----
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

            # ---- NOUVEAU V3 : extraction appel d'outil depuis tools/call ----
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
                    "detail": ("Inventaire des outils MCP accessible sans "
                               "authentification — confused deputy potentiel")
                }
                alertes.append(alerte)
                ecrire_jsonl(alerte, chemin_log)

            continue

        # ---- Cas 2 : c'est une RÉPONSE (serveur -> client) ----
        # NOUVEAU EN V3 : on lit les réponses pour extraire la liste
        # complète des outils depuis les réponses à tools/list.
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

    # ---- Alerte fréquence anormale (identique v2) ----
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
                               "— comportement automatisé suspect")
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


# ---------------------------------------------------------------------------
# Point d'entrée
# ---------------------------------------------------------------------------

def main():
    parser = argparse.ArgumentParser(
        description="MCP-SENTINEL v3 : Analyseur d'empreinte protocolaire "
                    "MCP complet (sécurité + graphe agents/outils)")
    parser.add_argument("pcap", help="Chemin vers le fichier PCAP à analyser")
    parser.add_argument("--output", "-o", default=None,
                        help="Fichier de sortie JSON complet")
    parser.add_argument("--logfile", "-l", default=None,
                        help="Fichier JSON Lines des alertes de sécurité (pour Wazuh)")
    parser.add_argument("--graphlog", "-g", default=None,
                        help="Fichier JSON Lines des événements de graphe "
                             "agents/outils (pour Neo4j)")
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
