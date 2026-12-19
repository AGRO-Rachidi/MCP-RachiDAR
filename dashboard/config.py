"""
MCP-RachiDAR, Configuration centralisée

Toutes les valeurs configurables sont ici, lues depuis les variables
d'environnement avec des valeurs par défaut pour le développement.

Pourquoi ce fichier existe :
  Mettre les credentials directement dans le code source (hardcoding)
  est une mauvaise pratique universelle. Si le dépôt est un jour rendu
  public, les mots de passe seraient exposés. Ce fichier lit les valeurs
  depuis l'environnement système, qui n'est jamais versionné dans Git.

Usage depuis app.py :
  from config import NEO4J_URI, NEO4J_USER, NEO4J_PASSWORD, ...
"""

import os
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "analyzer"))
import env_local                           # noqa: E402

env_local.charger()      # .env : avant, il fallait l'exporter soi-même (audit du 2026-12-10)

# ---- Racine du projet (un niveau au-dessus de dashboard/) ----
RACINE_PROJET = Path(__file__).parent.parent

# ---- Métadonnées de l'outil ----
VERSION     = "0.11.0-dev"
NOM         = "MCP-RachiDAR"
DESCRIPTION = (
    "Système de détection et gouvernance réseau des serveurs MCP "
    "non autorisés pour analystes SOC à ressources limitées"
)
AUTEUR      = "AGRO Tchêgoun Rachidi"
INSTITUTION = "Recherche indépendante (Bénin)"
DEPOT_GITHUB = "https://github.com/AGRO-Rachidi/MCP-RachiDAR"
DATE_BUILD  = "Décembre 2026"

# ---- Neo4j ----
NEO4J_URI      = os.getenv("NEO4J_URI",      "bolt://localhost:7687")
NEO4J_USER     = os.getenv("NEO4J_USER",     "neo4j")
# M10.3 : PAS de valeur de repli. Un mot de passe par défaut écrit ici serait connu
# de tous les lecteurs du dépôt ; sans NEO4J_PASSWORD, le tableau de bord affiche
# Neo4j comme indisponible au lieu d'essayer ce mot de passe public.
NEO4J_PASSWORD = os.getenv("NEO4J_PASSWORD") or None

# ---- Flask ----
FLASK_HOST  = os.getenv("FLASK_HOST",  "127.0.0.1")
FLASK_PORT  = int(os.getenv("FLASK_PORT",  "5000"))
FLASK_DEBUG = os.getenv("FLASK_DEBUG", "false").lower() == "true"
# ---- Sécurité du tableau de bord (M10.2) ----
# Noms d'hôte acceptés dans l'en-tête Host (tout autre : 421, contre le rebinding).
FLASK_HOTES = [h for h in os.getenv("FLASK_HOTES", "127.0.0.1,localhost").split(",") if h.strip()]
# TLS : certificat et clé (chemins) ; vides = HTTP sur la boucle locale.
FLASK_TLS_CERT = os.getenv("FLASK_TLS_CERT", "")
FLASK_TLS_CLE = os.getenv("FLASK_TLS_CLE", "")
# Comptes (hachés) : fichier HORS du dépôt, créé par scripts/gerer_utilisateurs.py.
FICHIER_COMPTES = os.getenv("MCP_RACHIDAR_COMPTES", str(RACINE_PROJET / "secrets" / "comptes.json"))

# ---- Fichiers de log ----
LOG_ALERTES = RACINE_PROJET / os.getenv(
    "LOG_ALERTES_PATH", "logs/mcp-rachidar.log")
LOG_GRAPHE  = RACINE_PROJET / os.getenv(
    "LOG_GRAPHE_PATH",  "logs/mcp-graph.log")

# Politique de l'utilisateur et décisions prises dans la page (jamais versionnées).
MA_POLITIQUE = os.getenv("MCP_RACHIDAR_POLITIQUE", str(RACINE_PROJET / "policy" / "ma_politique.yml"))
FICHIER_DECISIONS = os.getenv("MCP_RACHIDAR_DECISIONS", str(RACINE_PROJET / "policy" / "decisions.json"))

# ---- CVE couvertes et leurs références officielles ----
CVE_REFERENCES = {
    "CVE-2025-49596": {
        "titre":      "Absence d'authentification, MCP Inspector < 0.14.1",
        "classe":     "Absence d'authentification",
        "cvss":       9.4,
        "nvd_url":    "https://nvd.nist.gov/vuln/detail/CVE-2025-49596",
        "sigma_rule": "mcp_auth_absente.yml"
    },
    "CVE-2025-66414": {
        "titre":      "Rebinding DNS, SDK MCP TypeScript < 1.24.0",
        "classe":     "Rebinding DNS",
        "cvss":       8.1,
        "nvd_url":    "https://nvd.nist.gov/vuln/detail/CVE-2025-66414",
        "sigma_rule": "mcp_rebinding_dns.yml"
    },
    "CVE-2026-49257": {
        "titre":      "Confused Deputy, mcp-pinot ≤ 3.0.1",
        "classe":     "Confused Deputy",
        "cvss":       10.0,
        "nvd_url":    "https://nvd.nist.gov/vuln/detail/CVE-2026-49257",
        "sigma_rule": "mcp_confused_deputy.yml"
    }
}

# ---- Mapping conteneurs Docker (ip, port) → nom du conteneur ----
# Permet à l'action SOAR "Isoler" de savoir quel conteneur arrêter.
MAPPING_CONTENEURS = {
    # Cibles vulnérables
    ("127.0.0.1", 6300): "sentinel-target-dnsrebind-vuln",
    ("127.0.0.1", 6274): "sentinel-target-inspector-vuln",
    ("127.0.0.1", 6277): "sentinel-target-inspector-vuln",
    ("127.0.0.1", 8080): "sentinel-target-pinot-vuln",
    # Cibles témoins (corrigées) : incluses pour une couverture complète
    ("127.0.0.1", 6301): "sentinel-target-dnsrebind-patched",
    ("127.0.0.1", 6284): "sentinel-target-inspector-patched",
    ("127.0.0.1", 6287): "sentinel-target-inspector-patched",
}
