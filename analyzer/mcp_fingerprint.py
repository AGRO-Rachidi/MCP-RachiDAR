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
    detecter_version_protocole, verifier_desync,
    resultat_reponse, severite_selon_resultat, resultat_serveur,
    evenement_serveur_observe, reassembler_flux, decouper_messages_http,
)
from politique import (
    Politique, alertes_politique_requete, alertes_serveurs_non_declares,
)


def _alerte(ts_iso, type_, cve, severite, serveur, client, methode, version,
            detail, **extra):
    """Construit une alerte au schéma commun (PCAP et Zeek)."""
    a = {
        "timestamp": ts_iso, "source": "mcp-sentinel", "type": type_,
        "cve": cve, "severite": severite,
        "serveur_ip": serveur[0], "serveur_port": serveur[1],
        "client_ip": client[0], "client_port": client[1],
        "methode": methode,
        "protocole_version": version["protocole_version"],
        "epoque": version["epoque"],
        "detail": detail,
    }
    a.update(extra)
    return a


def analyser_pcap(chemin_fichier, chemin_log=None, chemin_graphlog=None,
                  politique=None):
    """politique : objet politique.Politique, ou None (pas de gouvernance)."""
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

    # Code HTTP de la première réponse de chaque flux TCP. Les alertes sont
    # gardées en mémoire jusqu'à la fin de la lecture pour recevoir ce code :
    # il distingue une tentative REJETÉE (4xx) d'une requête ACCEPTÉE (2xx),
    # ce qui change la priorité pour l'analyste (DESYNC_EN_TETE_CORPS).
    codes_flux = {}
    # Réponse 2xx portant une erreur JSON-RPC : la requête a été REFUSÉE par
    # le serveur au niveau du protocole, même si HTTP dit 200.
    erreurs_flux = set()
    # Réponse 2xx dont le résultat porte isError (erreur au niveau de l'OUTIL,
    # pas du protocole). Gardée ACCEPTE : un outil peut échouer après avoir
    # déjà agi. Signalée à titre d'information (docs/SEVERITE.md).
    erreurs_outil = set()

    # Mémorise, par (ip_serveur, port), le dernier agent identifié. Sert à
    # attribuer les tools/call suivants au bon agent sur l'époque héritée,
    # où seul initialize porte clientInfo.
    dernier_agent_par_serveur = {}
    agents_annonces = set()

    # Requêtes retenues pour la politique, évaluées APRÈS la lecture : un
    # serveur est identifié par l'ensemble des noms (Host) observés vers lui,
    # pas seulement par celui de sa première requête.
    requetes_politique = []
    hosts_par_serveur = defaultdict(set)

    # ---- Lecture : flux TCP réassemblés, puis messages HTTP complets ----
    # On ne lit plus paquet par paquet : un message peut s'étendre sur
    # plusieurs segments (voir mcp_common.reassembler_flux).
    segments = defaultdict(list)
    for paquet in paquets:
        if not (paquet.haslayer(IP) and paquet.haslayer(TCP)):
            continue
        charge = bytes(paquet[TCP].payload)
        if not charge:
            continue
        sens = (paquet[IP].src, paquet[TCP].sport, paquet[IP].dst, paquet[TCP].dport)
        segments[sens].append((paquet[TCP].seq, float(paquet.time), charge))

    messages = []
    for (ip_s, port_s, ip_d, port_d), segs in segments.items():
        flux, reperes = reassembler_flux(segs)
        for m in decouper_messages_http(flux):
            # Date du message : arrivée du segment qui porte son premier octet.
            ts_m = reperes[0][1]
            for position, t in reperes:
                if position > m["position"]:
                    break
                ts_m = t
            messages.append((ts_m, ip_s, port_s, ip_d, port_d, m))
    messages.sort(key=lambda x: x[0])

    for ts, ip_src, port_src, ip_dst, port_dst, msg in messages:
        # Le couple (ip_src, port_src) identifie le flux TCP du client : il
        # répond à la question de l'analyste "qui a envoyé cette requête ?"
        # et permet de relier chaque alerte à la vérité terrain d'un jeu de
        # données étiqueté, sans dépendre de l'ordre des alertes.
        ts_iso = datetime.fromtimestamp(ts, tz=timezone.utc).isoformat()
        premiere = msg["premiere_ligne"]
        requete = None
        if not premiere.startswith("HTTP/"):
            parties = premiere.split(" ")
            if len(parties) >= 3:
                requete = {"methode_http": parties[0], "chemin": parties[1],
                           "en_tetes": msg["en_tetes"], "corps": msg["corps"]}

        # ---- Cas 1 : c'est une REQUÊTE (client -> serveur) ----
        if requete:
            rpc = extraire_json_rpc(requete["corps"])
            if not rpc or rpc.get("method") not in MCP_METHODS:
                continue

            methode = rpc["method"]
            cle = (ip_dst, port_dst)
            client = (ip_src, port_src)
            en_tetes = requete["en_tetes"]
            version = detecter_version_protocole(en_tetes, rpc)

            if cle not in serveurs_mcp:
                serveurs_mcp[cle] = {
                    "ip": ip_dst, "port": port_dst,
                    "premiere_detection": ts,
                    "methodes_observees": set(),
                    "requetes_totales": 0, "requetes_sans_auth": 0,
                    "incoherences_host": [], "tools_list_sans_auth": 0,
                    "agents": set(), "outils": set(), "versions": set(),
                    "epoques": set(),
                }
            srv = serveurs_mcp[cle]
            srv["methodes_observees"].add(methode)
            srv["requetes_totales"] += 1
            srv["epoques"].add(version["epoque"])
            if version["protocole_version"]:
                srv["versions"].add(version["protocole_version"])
            horodatages_appels[cle].append(ts)

            # Évaluation des règles via la source unique de vérité (même
            # fonction que le parser Zeek et la suite de tests).
            hotes = politique.hotes_declares(port_dst) if politique else None
            evaluation = evaluer_requete(en_tetes, methode, ip_dst, hotes)
            hosts_par_serveur[cle].add(en_tetes.get("host", ""))
            auth_absente = evaluation["auth_absente"]
            params = rpc.get("params") or {}

            # ---- Identification de l'agent ----
            # Époque héritée : clientInfo dans initialize. Époque moderne :
            # clientInfo dans le _meta de CHAQUE requête (pas de poignée de
            # main), ce qui rend l'attribution plus fiable.
            client_info = None
            if methode == "initialize":
                client_info = params.get("clientInfo", {})
            elif isinstance(params.get("_meta"), dict):
                client_info = params["_meta"].get(
                    "io.modelcontextprotocol/clientInfo")
            if client_info:
                agent_id = identifiant_agent(client_info, ip_src)
                srv["agents"].add(agent_id)
                dernier_agent_par_serveur[cle] = agent_id
                if (agent_id, cle) not in agents_annonces:
                    agents_annonces.add((agent_id, cle))
                    ecrire_jsonl({
                        "timestamp": ts_iso, "evenement": "AGENT_CONNECTE",
                        "agent_id": agent_id,
                        "agent_nom": client_info.get("name", "inconnu"),
                        "agent_version": client_info.get("version", "inconnue"),
                        "serveur_ip": ip_dst, "serveur_port": port_dst,
                        "protocole_version": version["protocole_version"],
                        "epoque": version["epoque"],
                    }, chemin_graphlog)

            # ---- Extraction appel d'outil depuis tools/call ----
            if methode == "tools/call":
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
                    "authentifie": not auth_absente,
                    "protocole_version": version["protocole_version"],
                    "epoque": version["epoque"],
                }, chemin_graphlog)

            # ---- Alertes de sécurité (pilotées par evaluer_requete) ----
            if "AUTH_ABSENTE" in evaluation["types_alertes"]:
                srv["requetes_sans_auth"] += 1
                alertes.append(_alerte(
                    ts_iso, "AUTH_ABSENTE", "CVE-2025-49596", "CRITIQUE",
                    cle, client, methode, version,
                    "Requête MCP sans en-tête d'authentification"))

            if "REBINDING_DNS" in evaluation["types_alertes"]:
                valeur_host = evaluation["host_declare"]
                srv["incoherences_host"].append(valeur_host)
                alertes.append(_alerte(
                    ts_iso, "REBINDING_DNS", "CVE-2025-66414", "HAUTE",
                    cle, client, methode, version,
                    f"En-tête Host '{valeur_host}' incohérent avec l'IP de "
                    f"destination '{ip_dst}'",
                    host_declare=valeur_host, ip_reelle=ip_dst))

            if "INVENTAIRE_OUTILS_EXPOSE" in evaluation["types_alertes"]:
                srv["tools_list_sans_auth"] += 1
                alertes.append(_alerte(
                    ts_iso, "INVENTAIRE_OUTILS_EXPOSE", "CVE-2026-49257",
                    "CRITIQUE", cle, client, "tools/list", version,
                    "Inventaire des outils MCP accessible sans "
                    "authentification, confused deputy potentiel"))

            requetes_politique.append((cle, client, methode, version,
                                       params.get("name") if methode == "tools/call"
                                       else None, ts_iso))

            # ---- Désynchronisation en-tête / corps (révision 2026-07-28) ----
            # La sévérité définitive dépend de la réponse du serveur : elle
            # est fixée après la lecture complète (voir plus bas).
            desaccords = verifier_desync(en_tetes, rpc)
            if desaccords:
                resume = "; ".join(
                    f"{d['entete']}='{d['valeur_entete']}' contre corps="
                    f"'{d['valeur_corps']}'" for d in desaccords)
                alertes.append(_alerte(
                    ts_iso, "DESYNC_EN_TETE_CORPS", None, "HAUTE",
                    cle, client, methode, version,
                    f"En-têtes MCP en contradiction avec le corps JSON-RPC : "
                    f"{resume}", desaccords=desaccords))

            continue

        # ---- Cas 2 : c'est une RÉPONSE (serveur -> client) ----
        if premiere.startswith("HTTP/"):
            # Code HTTP : premier mot après "HTTP/1.1". Seule la première
            # réponse d'un flux compte (une requête par flux dans le labo ;
            # avec keep-alive, ce serait une approximation, voir limites).
            flux = (ip_dst, port_dst, ip_src, port_src)
            if flux not in codes_flux:
                try:
                    codes_flux[flux] = int(premiere.split(" ", 2)[1])
                except (IndexError, ValueError):
                    pass

            rpc = extraire_json_rpc(msg["corps"])
            if not rpc:
                continue
            if "error" in rpc:
                erreurs_flux.add(flux)
            elif isinstance(rpc.get("result"), dict) and rpc["result"].get("isError"):
                erreurs_outil.add(flux)

            resultat = rpc.get("result") or {}
            tools = resultat.get("tools") if isinstance(resultat, dict) else None
            if tools:
                # Ici, port_dst est le port du CLIENT (la réponse part du
                # serveur), donc on utilise ip_src (le serveur qui répond)
                # et on retrouve son port depuis la source du paquet.
                port_serveur = port_src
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

    # ---- Politique déclarative (gouvernance) ----
    for cle, client, methode, version, outil, ts_iso in requetes_politique:
        alertes.extend(alertes_politique_requete(
            politique, cle, client, methode, version, outil,
            hosts_par_serveur[cle], ts_iso))

    # ---- Résultat de la requête (M4.1) et sévérité qui en dépend ----
    resultats_serveur = defaultdict(list)
    for a in alertes:
        flux = (a["client_ip"], a["client_port"], a["serveur_ip"], a["serveur_port"])
        a["code_http"] = codes_flux.get(flux)
        a["resultat"] = resultat_reponse(a["code_http"], flux in erreurs_flux)
        if flux in erreurs_outil:
            a["erreur_outil"] = True
        a["severite"] = severite_selon_resultat(a["type"], a["resultat"], a["severite"])
    # Résultat de CHAQUE flux vers chaque serveur (pas seulement ceux qui ont
    # une alerte) pour qualifier les alertes de niveau serveur.
    for (ip_c, port_c, ip_s, port_s), code in codes_flux.items():
        resultats_serveur[(ip_s, port_s)].append(
            resultat_reponse(code, (ip_c, port_c, ip_s, port_s) in erreurs_flux))
    debut_niveau_serveur = len(alertes)

    # ---- Alerte fréquence anormale ----
    FENETRE_SECONDES, SEUIL_APPELS = 10, 8
    for cle, ts_list in horodatages_appels.items():
        ts_list.sort()
        for i, t in enumerate(ts_list):
            nb = sum(1 for t2 in ts_list[i:] if t2 - t <= FENETRE_SECONDES)
            if nb >= SEUIL_APPELS:
                alertes.append({
                    "timestamp": datetime.now(timezone.utc).isoformat(),
                    "source": "mcp-sentinel", "type": "FREQUENCE_ANORMALE",
                    "cve": None, "severite": "MOYENNE",
                    "serveur_ip": cle[0], "serveur_port": cle[1],
                    "nb_appels": nb, "fenetre_secondes": FENETRE_SECONDES,
                    "detail": (f"{nb} appels MCP en {FENETRE_SECONDES}s, "
                               "comportement automatisé suspect")
                })
                break

    alertes.extend(alertes_serveurs_non_declares(
        politique, hosts_par_serveur, datetime.now(timezone.utc).isoformat()))
    for a in alertes[debut_niveau_serveur:]:
        a["resultat"] = resultat_serveur(
            resultats_serveur.get((a["serveur_ip"], a["serveur_port"]), []))
        a["severite"] = severite_selon_resultat(a["type"], a["resultat"], a["severite"])

    for a in alertes:
        ecrire_jsonl(a, chemin_log)

    # ---- Éphémérité : une observation par serveur et par fenêtre ----
    for cle, ts_list in horodatages_appels.items():
        srv = serveurs_mcp[cle]
        ecrire_jsonl(evenement_serveur_observe(
            cle[0], cle[1], min(ts_list), max(ts_list), len(ts_list),
            chemin_fichier, srv["versions"], srv["epoques"],
            declare=(politique.entree_pour(cle[0], cle[1], hosts_par_serveur[cle])
                     is not None) if politique else None), chemin_graphlog)

    rapport = {
        "genere_le": datetime.now(timezone.utc).isoformat(),
        "version": "3.1",
        "fichier_pcap": chemin_fichier,
        "fichier_log": chemin_log,
        "fichier_graphlog": chemin_graphlog,
        "resume": {
            "serveurs_mcp_detectes": len(serveurs_mcp),
            "alertes_totales": len(alertes),
            "critique": sum(1 for a in alertes if a["severite"] == "CRITIQUE"),
            "haute": sum(1 for a in alertes if a["severite"] == "HAUTE"),
            "moyenne": sum(1 for a in alertes if a["severite"] == "MOYENNE"),
            "basse": sum(1 for a in alertes if a["severite"] == "BASSE")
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
                "outils_observes": sorted(v["outils"]),
                "versions_protocole": sorted(v["versions"]),
                "epoques": sorted(v["epoques"]),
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
    parser.add_argument("--politique", "-p", default=None,
                        help="Politique déclarative YAML (ex. "
                             "policy/mcp_autorises.yml) : active les alertes "
                             "de gouvernance et les noms DNS légitimes")
    args = parser.parse_args()

    politique = Politique.charger(args.politique) if args.politique else None
    rapport = analyser_pcap(args.pcap, chemin_log=args.logfile,
                            chemin_graphlog=args.graphlog, politique=politique)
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
