#!/usr/bin/env python3
"""
MCP-SENTINEL — Module d'empreinte protocolaire (section 3.3 du mémoire)

Analyse un fichier PCAP et identifie les serveurs MCP présents sur le réseau,
en détectant les signatures de vulnérabilité documentées au tableau 3.2 :

  - CVE-2025-49596 : absence d'en-tête Authorization sur requête MCP
  - CVE-2025-66414 : en-tête Host incohérent avec l'IP de destination
  - CVE-2026-49257 : inventaire d'outils MCP exposé sans authentification

Usage :
  python3 mcp_fingerprint.py <fichier.pcap>
  python3 mcp_fingerprint.py <fichier.pcap> --output rapport.json

Auteur : AGRO-Rachidi (mémoire d'ingénieur ENSGMM/UNSTIM)
"""

import json
import sys
import argparse
from datetime import datetime, timezone
from collections import defaultdict
from scapy.all import rdpcap, TCP, IP, Raw
from scapy.layers.http import HTTP


# ---------------------------------------------------------------------------
# Constantes
# ---------------------------------------------------------------------------

# Méthodes JSON-RPC définies par la spécification MCP (Model Context Protocol)
# Source : https://spec.modelcontextprotocol.io
MCP_METHODS = {
    "initialize",
    "tools/list",
    "tools/call",
    "resources/list",
    "prompts/list",
    "notifications/initialized",
    "ping"
}

# En-têtes HTTP indiquant la présence d'une authentification
AUTH_HEADERS = {"authorization", "x-api-key", "x-auth-token", "x-mcp-token"}


# ---------------------------------------------------------------------------
# Fonctions d'extraction du trafic réseau
# ---------------------------------------------------------------------------

def extraire_payload(paquet):
    """
    Extrait le contenu textuel brut d'un paquet TCP.

    Un paquet réseau, c'est comme une enveloppe avec des couches :
    la couche IP (l'adresse), la couche TCP (le canal de communication),
    et la couche Raw (le contenu réel — le texte HTTP).
    """
    if paquet.haslayer(Raw):
        try:
            return paquet[Raw].load.decode("utf-8", errors="ignore")
        except Exception:
            return ""
    return ""


def parser_requete_http(payload):
    """
    Analyse un payload HTTP brut et extrait les éléments utiles.

    Structure d'une requête HTTP :
      POST /mcp HTTP/1.1        ← ligne de requête
      Content-Type: application/json  ← en-têtes
      Authorization: Bearer xyz

                                ← ligne vide séparatrice
      {"jsonrpc":"2.0",...}     ← corps (body)
    """
    lignes = payload.split("\r\n")
    if not lignes:
        return None

    # Vérifier que c'est bien une requête HTTP (et pas une réponse)
    premiere = lignes[0].strip()
    parties = premiere.split(" ")
    if len(parties) < 3:
        return None
    if not parties[2].startswith("HTTP/"):
        return None
    # Les réponses commencent par "HTTP/..." — on ne veut que les requêtes
    if parties[0].startswith("HTTP/"):
        return None

    methode_http = parties[0]   # GET, POST, etc.
    chemin = parties[1]         # /mcp, /sse, etc.

    # Extraction des en-têtes (tout ce qui est avant la ligne vide)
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
    Vérifie si le corps d'une requête HTTP contient une signature JSON-RPC MCP.

    Le protocole MCP utilise JSON-RPC 2.0. Un message MCP ressemble à :
      {"jsonrpc": "2.0", "method": "tools/list", "id": 1, "params": {}}

    Le trafic peut aussi être en format SSE (Server-Sent Events), où chaque
    message est préfixé par "data: " — on gère les deux cas.
    """
    if not corps:
        return None

    # Cas 1 : JSON direct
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

    # Cas 2 : format SSE ("data: {...}")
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
# Détections de vulnérabilités (tableau 3.2)
# ---------------------------------------------------------------------------

def verifier_auth_absente(en_tetes):
    """
    Détection CVE-2025-49596 : absence d'en-tête d'authentification.

    Un serveur MCP correctement sécurisé doit exiger un token Bearer
    ou équivalent. Si aucun en-tête d'auth n'est présent dans la requête
    ET que le serveur répond quand même, il est vulnérable.
    """
    presents = [h for h in AUTH_HEADERS if h in en_tetes]
    return len(presents) == 0, presents


def verifier_incoherence_host(en_tetes, ip_destination):
    """
    Détection CVE-2025-66414 : incohérence entre l'en-tête Host et l'IP.

    Dans une attaque de rebinding DNS, le navigateur de la victime envoie
    une requête avec un en-tête Host pointant vers un domaine externe
    (ex: attacker.evil.com), mais la requête atterrit sur l'IP locale du
    serveur MCP. Un serveur vulnérable ne vérifie pas cette incohérence.
    """
    host = en_tetes.get("host", "")
    if not host:
        return False, ""

    nom_hote = host.split(":")[0]
    hotes_legit = {"localhost", "127.0.0.1", ip_destination}
    est_incoherent = nom_hote not in hotes_legit
    return est_incoherent, nom_hote


# ---------------------------------------------------------------------------
# Analyse principale
# ---------------------------------------------------------------------------

def analyser_pcap(chemin_fichier):
    """
    Fonction principale : lit un PCAP et produit un rapport structuré.
    """
    print(f"[MCP-SENTINEL] Lecture : {chemin_fichier}", file=sys.stderr)

    try:
        paquets = rdpcap(chemin_fichier)
    except Exception as e:
        print(f"[ERREUR] Impossible de lire le fichier : {e}", file=sys.stderr)
        sys.exit(1)

    print(f"[MCP-SENTINEL] {len(paquets)} paquets chargés", file=sys.stderr)

    # Structures de données
    serveurs_mcp = {}                        # {(ip, port): données}
    horodatages_appels = defaultdict(list)   # {(ip, port): [timestamps]}
    alertes = []

    for paquet in paquets:
        # On ne traite que les paquets IP + TCP
        if not (paquet.haslayer(IP) and paquet.haslayer(TCP)):
            continue

        ip_src = paquet[IP].src
        ip_dst = paquet[IP].dst
        port_dst = paquet[TCP].dport

        payload = extraire_payload(paquet)
        if not payload:
            continue

        # Parser la requête HTTP
        requete = parser_requete_http(payload)
        if not requete:
            continue

        # Détecter la signature MCP
        sig = detecter_signature_mcp(requete["corps"])
        if not sig:
            continue

        # --- Serveur MCP identifié ---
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

        # ---- Alerte 1 : absence d'authentification (CVE-2025-49596) ----
        auth_absente, _ = verifier_auth_absente(requete["en_tetes"])
        if auth_absente:
            srv["requetes_sans_auth"] += 1
            alertes.append({
                "type": "AUTH_ABSENTE",
                "cve": "CVE-2025-49596",
                "severite": "CRITIQUE",
                "serveur": f"{ip_dst}:{port_dst}",
                "methode": sig["methode_jsonrpc"],
                "detail": "Requête MCP acceptée sans en-tête Authorization"
            })

        # ---- Alerte 2 : incohérence Host — rebinding DNS (CVE-2025-66414) ----
        incoherent, valeur_host = verifier_incoherence_host(
            requete["en_tetes"], ip_dst
        )
        if incoherent:
            srv["incoherences_host"].append(valeur_host)
            alertes.append({
                "type": "REBINDING_DNS",
                "cve": "CVE-2025-66414",
                "severite": "HAUTE",
                "serveur": f"{ip_dst}:{port_dst}",
                "methode": sig["methode_jsonrpc"],
                "detail": (
                    f"En-tête Host '{valeur_host}' incohérent "
                    f"avec l'IP de destination '{ip_dst}'"
                )
            })

        # ---- Alerte 3 : tools/list sans auth — confused deputy (CVE-2026-49257) ----
        if sig["methode_jsonrpc"] == "tools/list" and auth_absente:
            srv["tools_list_sans_auth"] += 1
            alertes.append({
                "type": "INVENTAIRE_OUTILS_EXPOSE",
                "cve": "CVE-2026-49257",
                "severite": "CRITIQUE",
                "serveur": f"{ip_dst}:{port_dst}",
                "methode": "tools/list",
                "detail": (
                    "Inventaire des outils MCP accessible sans authentification "
                    "— confused deputy potentiel"
                )
            })

    # ---- Alerte 4 : fréquence anormale d'appels ----
    FENETRE_SECONDES = 10
    SEUIL_APPELS = 8
    for cle, ts_list in horodatages_appels.items():
        ts_list.sort()
        for i, t in enumerate(ts_list):
            nb_dans_fenetre = sum(
                1 for t2 in ts_list[i:]
                if t2 - t <= FENETRE_SECONDES
            )
            if nb_dans_fenetre >= SEUIL_APPELS:
                alertes.append({
                    "type": "FREQUENCE_ANORMALE",
                    "cve": None,
                    "severite": "MOYENNE",
                    "serveur": f"{cle[0]}:{cle[1]}",
                    "detail": (
                        f"{nb_dans_fenetre} appels MCP en {FENETRE_SECONDES}s "
                        "— comportement automatisé suspect"
                    )
                })
                break

    # ---- Rapport final ----
    rapport = {
        "genere_le": datetime.now(timezone.utc).isoformat(),
        "fichier_pcap": chemin_fichier,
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
        description="MCP-SENTINEL : Analyseur d'empreinte protocolaire MCP"
    )
    parser.add_argument(
        "pcap",
        help="Chemin vers le fichier PCAP à analyser"
    )
    parser.add_argument(
        "--output", "-o",
        help="Fichier de sortie JSON (défaut : affichage dans le terminal)",
        default=None
    )
    args = parser.parse_args()

    rapport = analyser_pcap(args.pcap)
    sortie = json.dumps(rapport, indent=2, ensure_ascii=False)

    if args.output:
        with open(args.output, "w", encoding="utf-8") as f:
            f.write(sortie)
        print(f"[MCP-SENTINEL] Rapport écrit dans : {args.output}", file=sys.stderr)
    else:
        print(sortie)


if __name__ == "__main__":
    main()
