#!/usr/bin/env python3
"""
MCP-SENTINEL — Module d'empreinte protocolaire v2 (section 3.3 du mémoire)

Modifications v2 par rapport à v1 :
- Ajout d'une sortie fichier JSON Lines (une alerte par ligne)
  pour permettre l'ingestion par Wazuh en temps réel
- Argument --logfile pour spécifier le fichier de sortie log
- Les alertes sont écrites PENDANT l'analyse, pas seulement à la fin
- Chaque alerte enrichie avec timestamp ISO, serveur_ip, serveur_port
  séparés (pour faciliter le matching dans les règles Sigma)

Usage :
  python3 mcp_fingerprint_v2.py <fichier.pcap>
  python3 mcp_fingerprint_v2.py <fichier.pcap> --logfile ../logs/mcp-sentinel.log
  python3 mcp_fingerprint_v2.py <fichier.pcap> -o rapport.json -l mcp.log

Auteur : AGRO-Rachidi (mémoire d'ingénieur ENSGMM/UNSTIM)
"""

import json
import sys
import argparse
from datetime import datetime, timezone
from collections import defaultdict
from scapy.all import rdpcap, TCP, IP, Raw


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
# Écriture dans le fichier de log — NOUVEAU EN V2
# ---------------------------------------------------------------------------

def ecrire_alerte_log(alerte, chemin_log):
    """
    Écrit une alerte dans le fichier de log au format JSON Lines.

    JSON Lines = un objet JSON par ligne, sans virgule entre eux.
    C'est le format que Wazuh lit en temps réel : chaque nouvelle
    ligne = un nouvel événement à évaluer contre les règles.

    On ouvre le fichier en mode "append" (a) pour ajouter à la suite
    sans effacer ce qui existe déjà — crucial pour un log continu.
    """
    if not chemin_log:
        return
    try:
        with open(chemin_log, "a", encoding="utf-8") as f:
            f.write(json.dumps(alerte, ensure_ascii=False) + "\n")
    except Exception as e:
        print(f"[AVERTISSEMENT] Impossible d'écrire dans le log : {e}",
              file=sys.stderr)


# ---------------------------------------------------------------------------
# Fonctions d'extraction du trafic réseau
# ---------------------------------------------------------------------------

def extraire_payload(paquet):
    """Extrait le contenu textuel brut de la couche TCP d'un paquet."""
    if paquet.haslayer(Raw):
        try:
            return paquet[Raw].load.decode("utf-8", errors="ignore")
        except Exception:
            return ""
    return ""


def parser_requete_http(payload):
    """
    Analyse un payload brut et retourne les éléments d'une requête HTTP.
    Retourne None si le payload n'est pas une requête HTTP valide.
    """
    lignes = payload.split("\r\n")
    if not lignes:
        return None
    premiere = lignes[0].strip()
    parties = premiere.split(" ")
    if len(parties) < 3:
        return None
    if not parties[2].startswith("HTTP/"):
        return None
    if parties[0].startswith("HTTP/"):
        return None
    methode_http = parties[0]
    chemin = parties[1]
    en_tetes = {}
    debut_corps = 0
    for i, ligne in enumerate(lignes[1:], start=1):
        if ligne == "":
            debut_corps = i + 1
            break
        if ":" in ligne:
            cle, _, valeur = ligne.partition(":")
            en_tetes[cle.strip().lower()] = valeur.strip()
    corps = "\r\n".join(lignes[debut_corps:]) if debut_corps else ""
    return {
        "methode_http": methode_http,
        "chemin": chemin,
        "en_tetes": en_tetes,
        "corps": corps
    }


# ---------------------------------------------------------------------------
# Détection de la signature protocolaire MCP
# ---------------------------------------------------------------------------

def detecter_signature_mcp(corps):
    """
    Vérifie si le corps contient une signature JSON-RPC MCP valide.
    Gère les deux formats : JSON pur et SSE (préfixé par 'data: ').
    """
    if not corps:
        return None
    try:
        data = json.loads(corps)
        if data.get("jsonrpc") == "2.0" and data.get("method") in MCP_METHODS:
            return {
                "methode_jsonrpc": data["method"],
                "id": data.get("id"),
                "params": data.get("params", {})
            }
    except (json.JSONDecodeError, AttributeError):
        pass
    for ligne in corps.split("\n"):
        ligne = ligne.strip()
        if ligne.startswith("data:"):
            try:
                data = json.loads(ligne[5:].strip())
                if data.get("jsonrpc") == "2.0" and data.get("method") in MCP_METHODS:
                    return {
                        "methode_jsonrpc": data["method"],
                        "id": data.get("id"),
                        "params": data.get("params", {})
                    }
            except Exception:
                pass
    return None


# ---------------------------------------------------------------------------
# Détections de vulnérabilités
# ---------------------------------------------------------------------------

def verifier_auth_absente(en_tetes):
    """CVE-2025-49596 : aucun en-tête d'authentification présent."""
    presents = [h for h in AUTH_HEADERS if h in en_tetes]
    return len(presents) == 0, presents


def verifier_incoherence_host(en_tetes, ip_destination):
    """CVE-2025-66414 : en-tête Host incohérent avec l'IP de destination."""
    host = en_tetes.get("host", "")
    if not host:
        return False, ""
    nom_hote = host.split(":")[0]
    hotes_legit = {"localhost", "127.0.0.1", ip_destination}
    return nom_hote not in hotes_legit, nom_hote


# ---------------------------------------------------------------------------
# Analyse principale
# ---------------------------------------------------------------------------

def analyser_pcap(chemin_fichier, chemin_log=None):
    """
    Lit un fichier PCAP, détecte les serveurs MCP et les vulnérabilités,
    écrit les alertes dans le fichier de log au fur et à mesure,
    et retourne un rapport JSON complet à la fin.
    """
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

    for paquet in paquets:
        if not (paquet.haslayer(IP) and paquet.haslayer(TCP)):
            continue

        ip_dst = paquet[IP].dst
        port_dst = paquet[TCP].dport

        payload = extraire_payload(paquet)
        if not payload:
            continue

        requete = parser_requete_http(payload)
        if not requete:
            continue

        sig = detecter_signature_mcp(requete["corps"])
        if not sig:
            continue

        cle = (ip_dst, port_dst)
        ts = float(paquet.time)

        if cle not in serveurs_mcp:
            serveurs_mcp[cle] = {
                "ip": ip_dst,
                "port": port_dst,
                "premiere_detection": ts,
                "methodes_observees": set(),
                "requetes_totales": 0,
                "requetes_sans_auth": 0,
                "incoherences_host": [],
                "tools_list_sans_auth": 0
            }

        srv = serveurs_mcp[cle]
        srv["methodes_observees"].add(sig["methode_jsonrpc"])
        srv["requetes_totales"] += 1
        horodatages_appels[cle].append(ts)
        ts_iso = datetime.fromtimestamp(ts, tz=timezone.utc).isoformat()

        # ---- Alerte 1 : absence d'authentification (CVE-2025-49596) ----
        auth_absente, _ = verifier_auth_absente(requete["en_tetes"])
        if auth_absente:
            srv["requetes_sans_auth"] += 1
            alerte = {
                "timestamp": ts_iso,
                "source": "mcp-sentinel",
                "type": "AUTH_ABSENTE",
                "cve": "CVE-2025-49596",
                "severite": "CRITIQUE",
                "serveur_ip": ip_dst,
                "serveur_port": port_dst,
                "methode": sig["methode_jsonrpc"],
                "detail": "Requête MCP acceptée sans en-tête Authorization"
            }
            alertes.append(alerte)
            ecrire_alerte_log(alerte, chemin_log)

        # ---- Alerte 2 : incohérence Host — rebinding DNS (CVE-2025-66414) ----
        incoherent, valeur_host = verifier_incoherence_host(
            requete["en_tetes"], ip_dst
        )
        if incoherent:
            srv["incoherences_host"].append(valeur_host)
            alerte = {
                "timestamp": ts_iso,
                "source": "mcp-sentinel",
                "type": "REBINDING_DNS",
                "cve": "CVE-2025-66414",
                "severite": "HAUTE",
                "serveur_ip": ip_dst,
                "serveur_port": port_dst,
                "methode": sig["methode_jsonrpc"],
                "host_declare": valeur_host,
                "ip_reelle": ip_dst,
                "detail": (
                    f"En-tête Host '{valeur_host}' incohérent "
                    f"avec l'IP de destination '{ip_dst}'"
                )
            }
            alertes.append(alerte)
            ecrire_alerte_log(alerte, chemin_log)

        # ---- Alerte 3 : tools/list sans auth — confused deputy (CVE-2026-49257) ----
        if sig["methode_jsonrpc"] == "tools/list" and auth_absente:
            srv["tools_list_sans_auth"] += 1
            alerte = {
                "timestamp": ts_iso,
                "source": "mcp-sentinel",
                "type": "INVENTAIRE_OUTILS_EXPOSE",
                "cve": "CVE-2026-49257",
                "severite": "CRITIQUE",
                "serveur_ip": ip_dst,
                "serveur_port": port_dst,
                "methode": "tools/list",
                "detail": (
                    "Inventaire des outils MCP accessible sans "
                    "authentification — confused deputy potentiel"
                )
            }
            alertes.append(alerte)
            ecrire_alerte_log(alerte, chemin_log)

    # ---- Alerte 4 : fréquence anormale d'appels ----
    FENETRE_SECONDES = 10
    SEUIL_APPELS = 8
    for cle, ts_list in horodatages_appels.items():
        ts_list.sort()
        for i, t in enumerate(ts_list):
            nb = sum(1 for t2 in ts_list[i:] if t2 - t <= FENETRE_SECONDES)
            if nb >= SEUIL_APPELS:
                alerte = {
                    "timestamp": datetime.now(timezone.utc).isoformat(),
                    "source": "mcp-sentinel",
                    "type": "FREQUENCE_ANORMALE",
                    "cve": None,
                    "severite": "MOYENNE",
                    "serveur_ip": cle[0],
                    "serveur_port": cle[1],
                    "nb_appels": nb,
                    "fenetre_secondes": FENETRE_SECONDES,
                    "detail": (
                        f"{nb} appels MCP en {FENETRE_SECONDES}s "
                        "— comportement automatisé suspect"
                    )
                }
                alertes.append(alerte)
                ecrire_alerte_log(alerte, chemin_log)
                break

    rapport = {
        "genere_le": datetime.now(timezone.utc).isoformat(),
        "version": "2.0",
        "fichier_pcap": chemin_fichier,
        "fichier_log": chemin_log,
        "resume": {
            "serveurs_mcp_detectes": len(serveurs_mcp),
            "alertes_totales": len(alertes),
            "critique": sum(1 for a in alertes if a["severite"] == "CRITIQUE"),
            "haute": sum(1 for a in alertes if a["severite"] == "HAUTE"),
            "moyenne": sum(1 for a in alertes if a["severite"] == "MOYENNE")
        },
        "serveurs_mcp": [
            {
                "ip": v["ip"],
                "port": v["port"],
                "methodes_observees": sorted(v["methodes_observees"]),
                "requetes_totales": v["requetes_totales"],
                "requetes_sans_auth": v["requetes_sans_auth"],
                "incoherences_host": v["incoherences_host"],
                "tools_list_sans_auth": v["tools_list_sans_auth"]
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
        description="MCP-SENTINEL v2 : Analyseur d'empreinte protocolaire MCP"
    )
    parser.add_argument("pcap", help="Chemin vers le fichier PCAP à analyser")
    parser.add_argument(
        "--output", "-o",
        help="Fichier de sortie JSON complet (défaut : terminal)",
        default=None
    )
    parser.add_argument(
        "--logfile", "-l",
        help="Fichier de log JSON Lines pour ingestion Wazuh (une alerte par ligne)",
        default=None
    )
    args = parser.parse_args()

    rapport = analyser_pcap(args.pcap, chemin_log=args.logfile)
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
        print(f"[MCP-SENTINEL] {nb} alerte(s) écrite(s) dans : {args.logfile}",
              file=sys.stderr)


if __name__ == "__main__":
    main()
