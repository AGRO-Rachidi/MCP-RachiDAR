#!/usr/bin/env python3
"""
MCP-SENTINEL — Briques communes d'analyse MCP.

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

import json
import sys


# ---------------------------------------------------------------------------
# Constantes de protocole
# ---------------------------------------------------------------------------

# Méthodes JSON-RPC définies par la spécification MCP (Model Context Protocol).
MCP_METHODS = {
    "initialize",
    "tools/list",
    "tools/call",
    "resources/list",
    "prompts/list",
    "notifications/initialized",
    "ping",
}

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
        with open(chemin_fichier, "a", encoding="utf-8") as f:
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


def extraire_json_rpc(corps):
    """Renvoie le dict JSON-RPC 2.0 complet, en JSON pur ou en flux SSE."""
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
# Règles de détection (source unique de vérité)
# ---------------------------------------------------------------------------

def verifier_auth_absente(en_tetes):
    """(auth_absente: bool, en_tetes_auth_presents: list)."""
    presents = [h for h in AUTH_HEADERS if h in en_tetes]
    return len(presents) == 0, presents


def verifier_incoherence_host(en_tetes, ip_destination):
    """(incoherent: bool, nom_hote). Host absent -> pas d'incohérence."""
    host = en_tetes.get("host", "")
    if not host:
        return False, ""
    nom_hote = host.split(":")[0]
    hotes_legit = {"localhost", "127.0.0.1", ip_destination}
    return nom_hote not in hotes_legit, nom_hote


def evaluer_requete(en_tetes, methode, ip_destination):
    """Source unique de vérité des règles de détection côté requête.

    Le chemin PCAP (mcp_fingerprint.py), le parser Zeek (zeek_parser.py) et la
    suite de tests appellent cette même fonction : aucune divergence possible
    entre la logique exécutée et celle qui est vérifiée.

    types_alertes : liste des classes levées (vide = sain selon les règles).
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


def identifiant_agent(client_info, ip_source):
    """Identifiant lisible d'un agent depuis clientInfo, sinon repli sur l'IP."""
    if client_info and client_info.get("name"):
        nom = client_info["name"]
        version = client_info.get("version", "inconnue")
        return f"{nom}@{version}"
    return f"agent-non-identifie@{ip_source}"
