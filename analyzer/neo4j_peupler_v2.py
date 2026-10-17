#!/usr/bin/env python3
"""
MCP-SENTINEL — Couche 4 v2 : Peuplement complet du graphe Neo4j

Construit le graphe complet à 4 types de noeuds prévu par le mémoire
(section 3.5) : Host, MCPServer, Tool, Agent — reliés par EXPOSES,
INVOKES, RUNS_ON.

Schéma retenu (déduit du texte du mémoire "où sont les serveurs MCP,
qui les expose, quels outils sont accessibles") :

    (Host)   -[:EXPOSES]->  (MCPServer)
    (Tool)   -[:RUNS_ON]->  (MCPServer)
    (Agent)  -[:INVOKES]->  (Tool)

Ce script lit DEUX fichiers produits par mcp_fingerprint_v3.py :
  - logs/mcp-sentinel.log : les alertes de sécurité (AUTH_ABSENTE, etc.)
  - logs/mcp-graph.log    : les événements de structure (AGENT_CONNECTE,
                            OUTIL_EXPOSE, OUTIL_INVOQUE)

Usage :
  python3 neo4j_peupler_v2.py
  python3 neo4j_peupler_v2.py logs/mcp-sentinel.log logs/mcp-graph.log

Auteur : AGRO-Rachidi (MCP-SENTINEL, ENSGMM/UNSTIM)
"""

import os
import json
import sys
from pathlib import Path
from neo4j import GraphDatabase


# Connexion Neo4j lue depuis l'environnement (mêmes variables que .env).
# Pourquoi : aucun mot de passe en dur dans un fichier versionné.
URI      = os.getenv("NEO4J_URI",      "bolt://localhost:7687")
USER     = os.getenv("NEO4J_USER",     "neo4j")
PASSWORD = os.getenv("NEO4J_PASSWORD", "change-me-in-env-file")


# ---------------------------------------------------------------------------
# Contraintes d'unicité
# ---------------------------------------------------------------------------

def creer_contraintes(session):
    """
    Une contrainte par type de noeud identifiable de façon unique.
    Tool n'a pas de clé naturelle unique à lui seul (le nom "echo" peut
    exister sur plusieurs serveurs) — on ne met donc pas de contrainte
    dessus, MERGE se chargera de l'unicité via la combinaison de propriétés.
    """
    session.run("""
        CREATE CONSTRAINT host_ip IF NOT EXISTS
        FOR (h:Host) REQUIRE h.ip IS UNIQUE
    """)
    session.run("""
        CREATE CONSTRAINT agent_id IF NOT EXISTS
        FOR (a:Agent) REQUIRE a.agent_id IS UNIQUE
    """)
    print("[COUCHE 4] Contraintes d'unicité créées (Host, Agent).")


# ---------------------------------------------------------------------------
# Traitement des alertes de sécurité (logs/mcp-sentinel.log)
# Identique à la version précédente — inchangé
# ---------------------------------------------------------------------------

def peupler_depuis_alerte(tx, alerte):
    ip, port, ts = alerte["serveur_ip"], alerte["serveur_port"], alerte["timestamp"]

    tx.run("""
        MERGE (h:Host {ip: $ip})
        ON CREATE SET h.premiere_detection = $ts
        ON MATCH  SET h.derniere_vue       = $ts
    """, ip=ip, ts=ts)

    tx.run("""
        MERGE (s:MCPServer {ip: $ip, port: $port})
        ON CREATE SET
            s.premiere_detection       = $ts,
            s.authentifie              = true,
            s.inventorie               = false,
            s.vulnerable_dns_rebinding = false,
            s.outils_exposes_sans_auth = false,
            s.vulnerabilites           = [],
            s.statut                   = "actif"
        ON MATCH SET s.derniere_vue = $ts
    """, ip=ip, port=port, ts=ts)

    tx.run("""
        MATCH (h:Host {ip: $ip})
        MATCH (s:MCPServer {ip: $ip, port: $port})
        MERGE (h)-[:EXPOSES]->(s)
    """, ip=ip, port=port)

    tx.run("""
        MATCH (s:MCPServer {ip: $ip, port: $port})
        MERGE (a:Alerte {
            timestamp: $ts, type: $type,
            serveur_ip: $ip, serveur_port: $port
        })
        ON CREATE SET
            a.cve = $cve, a.severite = $severite,
            a.detail = $detail, a.methode = $methode
        MERGE (s)-[:A_ALERTE]->(a)
    """, ip=ip, port=port, ts=ts, type=alerte["type"],
         cve=alerte.get("cve") or "", severite=alerte.get("severite", ""),
         detail=alerte.get("detail", ""), methode=alerte.get("methode", ""))


TRAITEMENTS_ALERTE = {
    "AUTH_ABSENTE": lambda tx, a: tx.run("""
        MATCH (s:MCPServer {ip: $ip, port: $port}) SET s.authentifie = false
        WITH s WHERE NOT $cve IN s.vulnerabilites
        SET s.vulnerabilites = s.vulnerabilites + [$cve]
    """, ip=a["serveur_ip"], port=a["serveur_port"], cve="CVE-2025-49596"),

    "REBINDING_DNS": lambda tx, a: tx.run("""
        MATCH (s:MCPServer {ip: $ip, port: $port})
        SET s.vulnerable_dns_rebinding = true, s.host_declare = $hd
        WITH s WHERE NOT $cve IN s.vulnerabilites
        SET s.vulnerabilites = s.vulnerabilites + [$cve]
    """, ip=a["serveur_ip"], port=a["serveur_port"],
         hd=a.get("host_declare", "inconnu"), cve="CVE-2025-66414"),

    "INVENTAIRE_OUTILS_EXPOSE": lambda tx, a: tx.run("""
        MATCH (s:MCPServer {ip: $ip, port: $port})
        SET s.outils_exposes_sans_auth = true
        WITH s WHERE NOT $cve IN s.vulnerabilites
        SET s.vulnerabilites = s.vulnerabilites + [$cve]
    """, ip=a["serveur_ip"], port=a["serveur_port"], cve="CVE-2026-49257"),
}


# ---------------------------------------------------------------------------
# NOUVEAU : traitement des événements de graphe (logs/mcp-graph.log)
# ---------------------------------------------------------------------------

def traiter_agent_connecte(tx, evt):
    """
    Crée le noeud Agent. On ne crée PAS encore de relation ici : un agent
    qui vient de dire "bonjour" (initialize) n'a pas forcément encore
    invoqué d'outil. La relation INVOKES sera créée au moment réel
    de l'invocation (OUTIL_INVOQUE), pas au moment de la connexion.
    """
    tx.run("""
        MERGE (a:Agent {agent_id: $agent_id})
        ON CREATE SET
            a.nom = $nom, a.version = $version,
            a.premiere_connexion = $ts
        ON MATCH SET a.derniere_connexion = $ts
    """, agent_id=evt["agent_id"], nom=evt["agent_nom"],
         version=evt["agent_version"], ts=evt["timestamp"])


def traiter_outil_expose(tx, evt):
    """
    Crée le noeud Tool et la relation Tool -[:RUNS_ON]-> MCPServer.
    Un Tool est identifié par son nom ET le serveur qui l'expose,
    car le même nom d'outil ("echo") pourrait exister sur deux
    serveurs MCP différents sans être le même outil.
    """
    tx.run("""
        MATCH (s:MCPServer {ip: $ip, port: $port})
        MERGE (t:Tool {nom: $nom, serveur_ip: $ip, serveur_port: $port})
        ON CREATE SET t.description = $description
        MERGE (t)-[:RUNS_ON]->(s)
    """, nom=evt["outil"], description=evt.get("description", ""),
         ip=evt["serveur_ip"], port=evt["serveur_port"])


def traiter_outil_invoque(tx, evt):
    """
    Crée (si besoin) le noeud Agent et le noeud Tool, puis la relation
    Agent -[:INVOKES]-> Tool. C'est ICI que la relation d'invocation
    réelle est enregistrée — au moment où l'action a effectivement eu lieu,
    pas au moment de la simple découverte de l'outil (tools/list).

    On enregistre aussi si cette invocation particulière était authentifiée
    ou non : ça permet de distinguer, pour un même outil, les invocations
    légitimes des invocations suspectes.
    """
    tx.run("""
        MERGE (a:Agent {agent_id: $agent_id})
        MERGE (t:Tool {nom: $outil, serveur_ip: $ip, serveur_port: $port})
        MERGE (a)-[r:INVOKES]->(t)
        ON CREATE SET r.premiere_invocation = $ts, r.nb_invocations = 1
        ON MATCH  SET r.derniere_invocation = $ts,
                      r.nb_invocations = r.nb_invocations + 1
        SET r.authentifie = $authentifie
    """, agent_id=evt["agent_id"], outil=evt["outil"],
         ip=evt["serveur_ip"], port=evt["serveur_port"],
         ts=evt["timestamp"], authentifie=evt.get("authentifie", False))


TRAITEMENTS_GRAPHE = {
    "AGENT_CONNECTE": traiter_agent_connecte,
    "OUTIL_EXPOSE":   traiter_outil_expose,
    "OUTIL_INVOQUE":  traiter_outil_invoque,
}


# ---------------------------------------------------------------------------
# Résumé enrichi
# ---------------------------------------------------------------------------

def afficher_resume(session):
    print("\n" + "=" * 68)
    print("  RÉSUMÉ DU GRAPHE NEO4J — MCP-SENTINEL (v2 : Host/Server/Tool/Agent)")
    print("=" * 68)

    compte = session.run("""
        MATCH (n) RETURN labels(n)[0] AS type, count(*) AS total
        ORDER BY type
    """)
    print("\n  Noeuds :")
    for r in compte:
        print(f"    {r['type']:<12} : {r['total']}")

    print("\n  Relations Agent -> Tool (INVOKES) :")
    invocations = session.run("""
        MATCH (a:Agent)-[r:INVOKES]->(t:Tool)-[:RUNS_ON]->(s:MCPServer)
        RETURN a.agent_id AS agent, t.nom AS outil,
               s.ip AS serveur_ip, s.port AS serveur_port,
               r.nb_invocations AS nb, r.authentifie AS auth
    """)
    for r in invocations:
        statut = "authentifié" if r["auth"] else "NON authentifié"
        print(f"    {r['agent']} --invoke({r['nb']}x, {statut})--> "
              f"{r['outil']} @ {r['serveur_ip']}:{r['serveur_port']}")

    print("\n  Interface graphique : http://localhost:7474")
    print("=" * 68 + "\n")


# ---------------------------------------------------------------------------
# Point d'entrée
# ---------------------------------------------------------------------------

def lire_jsonl(chemin):
    if not chemin.exists():
        print(f"[AVERTISSEMENT] Fichier non trouvé, ignoré : {chemin}")
        return []
    lignes = []
    with open(chemin, "r", encoding="utf-8") as f:
        for ligne in f:
            ligne = ligne.strip()
            if ligne:
                lignes.append(json.loads(ligne))
    return lignes


def main():
    chemin_alertes = Path(sys.argv[1]) if len(sys.argv) > 1 else Path("logs/mcp-sentinel.log")
    chemin_graphe  = Path(sys.argv[2]) if len(sys.argv) > 2 else Path("logs/mcp-graph.log")

    print(f"[COUCHE 4] Connexion à Neo4j sur {URI}...")
    driver = GraphDatabase.driver(URI, auth=(USER, PASSWORD))

    try:
        driver.verify_connectivity()
        print("[COUCHE 4] Connexion établie.")

        with driver.session() as session:
            creer_contraintes(session)

        alertes = lire_jsonl(chemin_alertes)
        evenements = lire_jsonl(chemin_graphe)
        print(f"[COUCHE 4] {len(alertes)} alertes + {len(evenements)} "
              f"événements de graphe à traiter.")

        with driver.session() as session:
            for alerte in alertes:
                session.execute_write(peupler_depuis_alerte, alerte)
                traitement = TRAITEMENTS_ALERTE.get(alerte["type"])
                if traitement:
                    session.execute_write(traitement, alerte)

            for evt in evenements:
                traitement = TRAITEMENTS_GRAPHE.get(evt["evenement"])
                if traitement:
                    session.execute_write(traitement, evt)

        print("[COUCHE 4] Peuplement terminé.")

        with driver.session() as session:
            afficher_resume(session)

    finally:
        driver.close()


if __name__ == "__main__":
    main()
