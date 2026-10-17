#!/usr/bin/env python3
"""
MCP-SENTINEL — Couche 4 : Peuplement du graphe Neo4j

Ce script lit le fichier de log JSON Lines produit par mcp_fingerprint_v2.py
et construit le graphe d'inventaire dans Neo4j.

Pour chaque alerte lue, il crée ou met à jour :
  - Un noeud Host (la machine qui héberge le serveur)
  - Un noeud MCPServer (le serveur MCP, avec ses propriétés de sécurité)
  - La relation EXPOSES entre Host et MCPServer
  - Un noeud Alerte (l'événement de sécurité détecté)
  - La relation A_ALERTE entre MCPServer et Alerte

Usage :
  python3 neo4j_peupler.py
  python3 neo4j_peupler.py logs/mcp-sentinel.log

Auteur : AGRO-Rachidi (MCP-SENTINEL, ENSGMM/UNSTIM)
"""

import os
import json
import sys
from pathlib import Path
from neo4j import GraphDatabase


# ---------------------------------------------------------------------------
# Configuration de la connexion Neo4j
# Lue depuis l'environnement (mêmes variables que .env et dashboard/config.py).
# Pourquoi : ne jamais coder un mot de passe en dur dans un fichier versionné.
# Les valeurs par défaut ne servent qu'au développement local.
# ---------------------------------------------------------------------------
URI      = os.getenv("NEO4J_URI",      "bolt://localhost:7687")
USER     = os.getenv("NEO4J_USER",     "neo4j")
PASSWORD = os.getenv("NEO4J_PASSWORD", "change-me-in-env-file")


# ---------------------------------------------------------------------------
# Création des contraintes d'unicité
# ---------------------------------------------------------------------------

def creer_contraintes(session):
    """
    Crée les contraintes d'unicité dans Neo4j.

    Une contrainte d'unicité, c'est comme dire à la base de données :
    "il ne peut jamais exister deux noeuds Host avec la même IP".
    Si on essaie d'en créer un deuxième, Neo4j le refuse.

    Cela renforce le MERGE : au lieu de juste "chercher avant d'insérer",
    la base garantit mathématiquement qu'il n'y a pas de doublon.

    IF NOT EXISTS : on peut relancer le script sans erreur si la contrainte
    existe déjà depuis un passage précédent.
    """
    session.run("""
        CREATE CONSTRAINT host_ip IF NOT EXISTS
        FOR (h:Host) REQUIRE h.ip IS UNIQUE
    """)
    print("[COUCHE 4] Contrainte d'unicité Host.ip créée.")


# ---------------------------------------------------------------------------
# Peuplement pour une alerte de type AUTH_ABSENTE
# ---------------------------------------------------------------------------

def traiter_auth_absente(tx, alerte):
    """
    CVE-2025-49596 : serveur MCP sans authentification.
    On marque le MCPServer comme non authentifié et on ajoute la CVE à sa liste.
    """
    ip   = alerte["serveur_ip"]
    port = alerte["serveur_port"]

    tx.run("""
        MATCH (s:MCPServer {ip: $ip, port: $port})
        SET s.authentifie = false
        WITH s
        WHERE NOT $cve IN s.vulnerabilites
        SET s.vulnerabilites = s.vulnerabilites + [$cve]
    """, ip=ip, port=port, cve="CVE-2025-49596")


# ---------------------------------------------------------------------------
# Peuplement pour une alerte de type REBINDING_DNS
# ---------------------------------------------------------------------------

def traiter_rebinding_dns(tx, alerte):
    """
    CVE-2025-66414 : incohérence Host / IP de destination.
    On marque le MCPServer comme vulnérable au rebinding DNS
    et on enregistre le Host falsifié détecté.
    """
    ip   = alerte["serveur_ip"]
    port = alerte["serveur_port"]

    tx.run("""
        MATCH (s:MCPServer {ip: $ip, port: $port})
        SET s.vulnerable_dns_rebinding = true,
            s.host_declare             = $host_declare
        WITH s
        WHERE NOT $cve IN s.vulnerabilites
        SET s.vulnerabilites = s.vulnerabilites + [$cve]
    """, ip=ip, port=port,
         host_declare=alerte.get("host_declare", "inconnu"),
         cve="CVE-2025-66414")


# ---------------------------------------------------------------------------
# Peuplement pour une alerte de type INVENTAIRE_OUTILS_EXPOSE
# ---------------------------------------------------------------------------

def traiter_inventaire_expose(tx, alerte):
    """
    CVE-2026-49257 : tools/list accessible sans authentification.
    On marque le MCPServer comme exposant ses outils sans contrôle d'accès.
    C'est le signal du confused deputy potentiel.
    """
    ip   = alerte["serveur_ip"]
    port = alerte["serveur_port"]

    tx.run("""
        MATCH (s:MCPServer {ip: $ip, port: $port})
        SET s.outils_exposes_sans_auth = true
        WITH s
        WHERE NOT $cve IN s.vulnerabilites
        SET s.vulnerabilites = s.vulnerabilites + [$cve]
    """, ip=ip, port=port, cve="CVE-2026-49257")


# ---------------------------------------------------------------------------
# Transaction principale : crée les noeuds et relations pour une alerte
# ---------------------------------------------------------------------------

def peupler_depuis_alerte(tx, alerte):
    """
    Crée ou met à jour les noeuds et relations pour une alerte.

    L'ordre est important :
    1. Host doit exister avant MCPServer (pour la relation EXPOSES)
    2. MCPServer doit exister avant Alerte (pour la relation A_ALERTE)
    """
    ip   = alerte["serveur_ip"]
    port = alerte["serveur_port"]
    ts   = alerte["timestamp"]

    # ---- 1. Noeud Host ----
    # MERGE = crée s'il n'existe pas, sinon met à jour.
    # ON CREATE : propriétés définies seulement à la création.
    # ON MATCH  : propriétés mises à jour à chaque passage.
    tx.run("""
        MERGE (h:Host {ip: $ip})
        ON CREATE SET h.premiere_detection = $ts
        ON MATCH  SET h.derniere_vue       = $ts
    """, ip=ip, ts=ts)

    # ---- 2. Noeud MCPServer ----
    # On initialise authentifie=true et vulnerabilites=[] par défaut.
    # Les fonctions traiter_* mettront ces valeurs à jour selon les alertes.
    tx.run("""
        MERGE (s:MCPServer {ip: $ip, port: $port})
        ON CREATE SET
            s.premiere_detection       = $ts,
            s.authentifie              = true,
            s.inventorie               = false,
            s.vulnerable_dns_rebinding = false,
            s.outils_exposes_sans_auth = false,
            s.vulnerabilites           = []
        ON MATCH SET s.derniere_vue = $ts
    """, ip=ip, port=port, ts=ts)

    # ---- 3. Relation EXPOSES ----
    # MERGE sur la relation : créée une seule fois même si l'alerte revient.
    tx.run("""
        MATCH (h:Host     {ip: $ip})
        MATCH (s:MCPServer{ip: $ip, port: $port})
        MERGE (h)-[:EXPOSES]->(s)
    """, ip=ip, port=port)

    # ---- 4. Noeud Alerte ----
    # On identifie une alerte par son timestamp + type + serveur.
    # MERGE évite de créer deux fois la même alerte si on relance le script.
    tx.run("""
        MATCH (s:MCPServer {ip: $ip, port: $port})
        MERGE (a:Alerte {
            timestamp:    $ts,
            type:         $type,
            serveur_ip:   $ip,
            serveur_port: $port
        })
        ON CREATE SET
            a.cve      = $cve,
            a.severite = $severite,
            a.detail   = $detail,
            a.methode  = $methode
        MERGE (s)-[:A_ALERTE]->(a)
    """,
    ip=ip, port=port, ts=ts,
    type=alerte["type"],
    cve=alerte.get("cve") or "",
    severite=alerte.get("severite", ""),
    detail=alerte.get("detail", ""),
    methode=alerte.get("methode", ""))


# ---------------------------------------------------------------------------
# Routeur : appelle la bonne fonction selon le type d'alerte
# ---------------------------------------------------------------------------

TRAITEMENTS = {
    "AUTH_ABSENTE":           traiter_auth_absente,
    "REBINDING_DNS":          traiter_rebinding_dns,
    "INVENTAIRE_OUTILS_EXPOSE": traiter_inventaire_expose,
}

def traiter_alerte(session, alerte):
    """
    Exécute les deux transactions nécessaires pour une alerte :
    1. Création des noeuds/relations de base
    2. Mise à jour des propriétés de vulnérabilité selon le type
    """
    session.execute_write(peupler_depuis_alerte, alerte)

    traitement = TRAITEMENTS.get(alerte["type"])
    if traitement:
        session.execute_write(traitement, alerte)


# ---------------------------------------------------------------------------
# Résumé du graphe après peuplement
# ---------------------------------------------------------------------------

def afficher_resume(session):
    """
    Interroge Neo4j pour afficher un résumé lisible du graphe construit.
    Cette requête Cypher répond directement à la question de gouvernance SOC :
    "où sont mes serveurs MCP, sont-ils sécurisés, quelles CVE ont été détectées ?"
    """
    resultat = session.run("""
        MATCH (h:Host)-[:EXPOSES]->(s:MCPServer)
        OPTIONAL MATCH (s)-[:A_ALERTE]->(a:Alerte)
        RETURN
            h.ip                        AS hote,
            s.port                      AS port,
            s.authentifie               AS authentifie,
            s.inventorie                AS inventorie,
            s.vulnerable_dns_rebinding  AS vuln_dns,
            s.outils_exposes_sans_auth  AS outils_exposes,
            s.vulnerabilites            AS cves,
            count(a)                    AS nb_alertes
    """)

    print("\n" + "=" * 62)
    print("  RÉSUMÉ DU GRAPHE NEO4J — MCP-SENTINEL")
    print("=" * 62)

    for r in resultat:
        statut_auth  = "NON authentifié" if not r["authentifie"] else "Authentifié"
        statut_inv   = "Inventorié"      if r["inventorie"]     else "NON inventorié (shadow)"
        print(f"\n  Hôte         : {r['hote']}")
        print(f"  Port MCP     : {r['port']}")
        print(f"  Auth         : {statut_auth}")
        print(f"  Inventaire   : {statut_inv}")
        print(f"  CVE détectées: {r['cves']}")
        print(f"  Alertes      : {r['nb_alertes']}")
        if r["vuln_dns"]:
            print("  DNS rebinding: OUI")
        if r["outils_exposes"]:
            print("  Outils expo. : OUI (confused deputy potentiel)")

    print("\n" + "=" * 62)
    print(f"  Interface graphique : http://localhost:7474")
    print(f"  Identifiants        : voir le fichier .env (non versionné)")
    print("=" * 62 + "\n")


# ---------------------------------------------------------------------------
# Point d'entrée
# ---------------------------------------------------------------------------

def main():
    chemin_log = Path(sys.argv[1]) if len(sys.argv) > 1 \
                 else Path("logs/mcp-sentinel.log")

    if not chemin_log.exists():
        print(f"[ERREUR] Fichier non trouvé : {chemin_log}")
        sys.exit(1)

    print(f"[COUCHE 4] Connexion à Neo4j sur {URI}...")
    driver = GraphDatabase.driver(URI, auth=(USER, PASSWORD))

    try:
        driver.verify_connectivity()
        print("[COUCHE 4] Connexion établie.")

        with driver.session() as session:
            creer_contraintes(session)

        # Lecture du fichier de log
        alertes = []
        with open(chemin_log, "r", encoding="utf-8") as f:
            for ligne in f:
                ligne = ligne.strip()
                if ligne:
                    alertes.append(json.loads(ligne))

        print(f"[COUCHE 4] {len(alertes)} alertes lues depuis {chemin_log}")

        # Peuplement du graphe alerte par alerte
        with driver.session() as session:
            for i, alerte in enumerate(alertes, start=1):
                traiter_alerte(session, alerte)
                print(f"[COUCHE 4] ({i}/{len(alertes)}) {alerte['type']}")

        # Résumé final
        with driver.session() as session:
            afficher_resume(session)

    finally:
        driver.close()


if __name__ == "__main__":
    main()
