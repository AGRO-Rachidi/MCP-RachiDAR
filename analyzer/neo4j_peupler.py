#!/usr/bin/env python3
"""
MCP-RachiDAR, Couche 4 : Peuplement complet du graphe Neo4j

Construit le graphe complet à 4 types de noeuds prévu par la conception du projet
(section 3.5) : Host, MCPServer, Tool, Agent, reliés par EXPOSES,
INVOKES, RUNS_ON.

Schéma retenu (déduit de la conception du projet "où sont les serveurs MCP,
qui les expose, quels outils sont accessibles") :

    (Host)   -[:EXPOSES]->  (MCPServer)
    (Tool)   -[:RUNS_ON]->  (MCPServer)
    (Agent)  -[:INVOKES]->  (Tool)

Ce script lit DEUX fichiers produits par mcp_fingerprint.py :
  - logs/mcp-rachidar.log : les alertes de sécurité (AUTH_ABSENTE, etc.)
  - logs/mcp-graph.log    : les événements de structure (AGENT_CONNECTE,
                            OUTIL_EXPOSE, OUTIL_INVOQUE)

Usage :
  python3 neo4j_peupler.py
  python3 neo4j_peupler.py logs/mcp-rachidar.log logs/mcp-graph.log

Auteur : AGRO-Rachidi (MCP-RachiDAR)
"""

import os
import json
import sys
from pathlib import Path
from neo4j import GraphDatabase

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from agregation import _epoch, _RANG  # agrégation des alertes (M6.7.2)
import constats as cst                  # M9.7 : PRINCIPE et constats (source unique)


import env_local  # noqa: E402

env_local.charger()      # .env : avant, il fallait l'exporter soi-même (audit du 2026-12-10)
# Connexion Neo4j lue depuis l'environnement (mêmes variables que .env).
# Pourquoi : aucun mot de passe en dur dans un fichier versionné.
URI      = os.getenv("NEO4J_URI",      "bolt://localhost:7687")
USER     = os.getenv("NEO4J_USER",     "neo4j")
# M10.3 : plus de valeur de repli (elle était connue de tous) ; contrôlée dans main().
PASSWORD = os.getenv("NEO4J_PASSWORD") or None
# Fenêtre d'agrégation des alertes (secondes), configurable (M6.7.2).
FENETRE_ALERTES = int(os.getenv("MCP_FENETRE_ALERTES", "60"))


# ---------------------------------------------------------------------------
# Contraintes d'unicité
# ---------------------------------------------------------------------------

def creer_contraintes(session):
    """
    Une contrainte par type de noeud identifiable de façon unique.
    Tool n'a pas de clé naturelle unique à lui seul (le nom "echo" peut
    exister sur plusieurs serveurs), on ne met donc pas de contrainte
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
# Traitement des alertes de sécurité (logs/mcp-rachidar.log)
# Identique à la version précédente, inchangé
# ---------------------------------------------------------------------------

def _fenetre_bucket(ts):
    """Indice de la tranche de temps d'un horodatage ISO (agrégation M6.7.2).
    Deux alertes d'un même (serveur, type) dans la même tranche sont fusionnées
    en un seul noeud Alerte. -1 si l'horodatage est illisible (groupe à part)."""
    e = _epoch(ts)
    return int(e // FENETRE_ALERTES) if e is not None else -1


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
            s.authentifie              = null,   // inconnu tant que rien ne le prouve (L20)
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
            type: $type, serveur_ip: $ip, serveur_port: $port, fenetre: $fenetre
        })
        ON CREATE SET
            a.cve = $cve, a.severite = $severite, a.rang = $rang,
            a.compte = 1, a.premiere = $ts, a.derniere = $ts,
            a.detail_exemple = $detail, a.fenetre_s = $fs
        ON MATCH SET
            a.compte   = a.compte + 1,
            a.derniere = CASE WHEN $ts > a.derniere THEN $ts ELSE a.derniere END,
            a.premiere = CASE WHEN $ts < a.premiere THEN $ts ELSE a.premiere END,
            a.severite = CASE WHEN $rang > coalesce(a.rang, 0) THEN $severite ELSE a.severite END,
            a.rang     = CASE WHEN $rang > coalesce(a.rang, 0) THEN $rang ELSE a.rang END
        MERGE (s)-[:A_ALERTE]->(a)
    """, ip=ip, port=port, ts=ts, type=alerte["type"],
         fenetre=_fenetre_bucket(ts), fs=FENETRE_ALERTES,
         cve=alerte.get("cve") or "", severite=alerte.get("severite", ""),
         rang=_RANG.get(alerte.get("severite", ""), 0),
         detail=alerte.get("detail", ""))


TRAITEMENTS_ALERTE = {
    "AUTH_ABSENTE": lambda tx, a: tx.run("""
        MATCH (s:MCPServer {ip: $ip, port: $port}) SET s.authentifie = false
    """, ip=a["serveur_ip"], port=a["serveur_port"]),
    # 9B.1 : plus de CVE de PRODUIT ajoutée d'office à n'importe quel serveur ;
    # s.vulnerabilites ne reçoit que les vulnérabilités d'un produit IDENTIFIÉ
    # (constat VERSION_VULNERABLE_CONNUE, traiter_constat).

    "REBINDING_DNS": lambda tx, a: tx.run("""
        MATCH (s:MCPServer {ip: $ip, port: $port})
        SET s.vulnerable_dns_rebinding = true, s.host_declare = $hd
    """, ip=a["serveur_ip"], port=a["serveur_port"],
         hd=a.get("host_declare", "inconnu")),

    "INVENTAIRE_OUTILS_EXPOSE": lambda tx, a: tx.run("""
        MATCH (s:MCPServer {ip: $ip, port: $port})
        SET s.outils_exposes_sans_auth = true
    """, ip=a["serveur_ip"], port=a["serveur_port"]),

    # Gouvernance (policy/mcp_autorises.yml) et conformité 2026-07-28 : ces
    # marques rendent la politique visible dans l'inventaire du dashboard.
    "SERVEUR_NON_DECLARE": lambda tx, a: tx.run("""
        MATCH (s:MCPServer {ip: $ip, port: $port}) SET s.declare = false
    """, ip=a["serveur_ip"], port=a["serveur_port"]),

    # Enveloppé dans une lambda : la fonction est définie plus bas dans le
    # module ; une référence nue ici lèverait NameError au chargement (le dict
    # est évalué avant la définition). La lambda diffère la résolution du nom
    # jusqu'à l'appel, quand le module est entièrement chargé.
    "CONNECTIVITE_SORTANTE_NON_DECLAREE": lambda tx, a: traiter_connectivite_sortante(tx, a),

    "HOTES_MULTIPLES": lambda tx, a: tx.run("""
        MATCH (s:MCPServer {ip: $ip, port: $port})
        SET s.hotes_multiples = true, s.hotes_observes = $hotes
    """, ip=a["serveur_ip"], port=a["serveur_port"],
         hotes=a.get("hotes_observes", [])),

    "OUTIL_NON_AUTORISE": lambda tx, a: tx.run("""
        MATCH (s:MCPServer {ip: $ip, port: $port})
        SET s.declare = true,
            s.outils_non_autorises = [o IN coalesce(s.outils_non_autorises, [])
                                      WHERE o <> $outil] + [$outil]
    """, ip=a["serveur_ip"], port=a["serveur_port"], outil=a.get("outil", "")),

    "VERSION_PROTOCOLE_OBSOLETE": lambda tx, a: tx.run("""
        MATCH (s:MCPServer {ip: $ip, port: $port}) SET s.version_obsolete = true
    """, ip=a["serveur_ip"], port=a["serveur_port"]),

    "DESYNC_EN_TETE_CORPS": lambda tx, a: tx.run("""
        MATCH (s:MCPServer {ip: $ip, port: $port})
        SET s.desync_acceptee = coalesce(s.desync_acceptee, false) OR $acceptee
    """, ip=a["serveur_ip"], port=a["serveur_port"],
         acceptee=a.get("resultat") == "ACCEPTE"),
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
    réelle est enregistrée, au moment où l'action a effectivement eu lieu,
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


def traiter_serveur_observe(tx, evt):
    """Éphémérité : première et dernière observation, nombre d'observations.

    Pourquoi ici et pas seulement depuis les alertes : un serveur MCP qui ne
    déclenche aucune alerte doit quand même figurer dans l'inventaire, sinon
    le SOC ignore jusqu'à son existence.

    Idempotence : chaque fenêtre d'analyse a un identifiant stable
    ("fenetre"). On ne compte une observation que si la fenêtre est nouvelle,
    donc rejouer la même analyse ne gonfle pas les compteurs. Les dates sont
    des chaînes ISO 8601 en UTC : leur ordre alphabétique est chronologique.
    """
    tx.run("""
        MERGE (h:Host {ip: $ip})
        ON CREATE SET h.premiere_detection = $debut
        MERGE (s:MCPServer {ip: $ip, port: $port})
        ON CREATE SET
            s.premiere_detection       = $debut,
            s.authentifie              = null,   // inconnu tant que rien ne le prouve (L20)
            s.inventorie               = false,
            s.vulnerable_dns_rebinding = false,
            s.outils_exposes_sans_auth = false,
            s.vulnerabilites           = [],
            s.statut                   = "actif",
            s.fenetres                 = [],
            s.nb_observations          = 0,
            s.nb_requetes              = 0
        MERGE (h)-[:EXPOSES]->(s)
        // Statut de déclaration : mis à jour même sur une fenêtre déjà vue
        // (c'est une propriété, pas un compteur : la réécrire est sans risque).
        SET s.declare = CASE WHEN $declare IS NULL THEN s.declare ELSE $declare END
        WITH s, coalesce(s.fenetres, []) AS deja
        WHERE NOT $fenetre IN deja
        SET s.fenetres             = deja + [$fenetre],
            s.nb_observations      = size(deja) + 1,
            s.nb_requetes          = coalesce(s.nb_requetes, 0) + $nb,
            s.premiere_observation = CASE
                WHEN s.premiere_observation IS NULL OR $debut < s.premiere_observation
                THEN $debut ELSE s.premiere_observation END,
            s.derniere_observation = CASE
                WHEN s.derniere_observation IS NULL OR $fin > s.derniere_observation
                THEN $fin ELSE s.derniere_observation END,
            s.versions_protocole   = [v IN coalesce(s.versions_protocole, [])
                                      WHERE NOT v IN $versions] + $versions
    """, ip=evt["serveur_ip"], port=evt["serveur_port"],
         declare=evt.get("declare"),
         debut=evt["premiere_observation"], fin=evt["derniere_observation"],
         nb=evt.get("nb_requetes", 0), fenetre=evt["fenetre"],
         versions=evt.get("versions_protocole", []))


def traiter_connectivite_sortante(tx, a):
    """Relation CONTACTE : le serveur MCP initie vers une destination non
    déclarée. La destination est un noeud Destination (ip, port)."""
    tx.run("""
        MERGE (s:MCPServer {ip: $ip})
        MERGE (d:Destination {ip: $dip, port: $dport})
        MERGE (s)-[r:CONTACTE]->(d)
        ON CREATE SET r.declare = false, r.premiere_vue = $ts
        SET r.derniere_vue = $ts
    """, ip=a["serveur_ip"], dip=a["destination_ip"],
         dport=a.get("destination_port"), ts=a.get("timestamp", ""))


def traiter_config_poste(tx, evt):
    """M9.3 : fichier de configuration MCP vu sur un poste (osquery).

    (Host)-[:CONFIGURE_MCP]->(ConfigMCP). Le contenu n'est jamais lu :
    seuls le chemin, le client déduit, l'empreinte et l'utilisateur."""
    tx.run("""
        MERGE (h:Host {ip: $ip})
        SET h.nom_poste = $poste,
            h.postes = [x IN coalesce(h.postes, []) WHERE x <> $poste] + [$poste],
            h.attribution_contestee = size([x IN coalesce(h.postes, []) WHERE x <> $poste]) > 0
        MERGE (c:ConfigMCP {poste: $poste, chemin: $chemin})
        SET c.client = $client, c.portee = $portee, c.sha256 = $sha256,
            c.utilisateur = $utilisateur, c.vu_le = $ts
        MERGE (h)-[:CONFIGURE_MCP]->(c)
    """, ip=evt.get("poste_ip") or evt["poste"], poste=evt["poste"],
         chemin=evt["chemin"], client=evt["client"], portee=evt.get("portee"),
         sha256=evt.get("sha256"), utilisateur=evt.get("utilisateur"),
         ts=evt["timestamp"])


def traiter_serveur_poste(tx, evt):
    """M9.3 : serveur MCP vu comme PROCESSUS sur un poste (osquery).

    Clé (ip du poste, port) : un serveur HTTP qui écoute sur le réseau a la
    MÊME clé que s'il était vu par une sonde réseau (fusion, M9.5). Un serveur
    stdio reçoit un port symbolique « stdio:<paquet> ». La liste sources dit
    qui l'a vu."""
    tx.run("""
        MERGE (h:Host {ip: $ip})
        SET h.nom_poste = $poste,
            h.postes = [x IN coalesce(h.postes, []) WHERE x <> $poste] + [$poste],
            h.attribution_contestee = size([x IN coalesce(h.postes, []) WHERE x <> $poste]) > 0
        MERGE (s:MCPServer {ip: $ip, port: $port})
        ON CREATE SET
            s.premiere_detection       = $ts,
            s.authentifie              = null,   // inconnu tant que rien ne le prouve (L20)
            s.inventorie               = false,
            s.vulnerable_dns_rebinding = false,
            s.outils_exposes_sans_auth = false,
            s.vulnerabilites           = [],
            s.statut                   = "actif",
            s.fenetres                 = [],
            s.nb_observations          = 0,
            s.nb_requetes              = 0
        SET s.transport     = $transport,
            s.paquet        = $paquet,
            s.commande      = $commande,
            s.expose_reseau = $expose,
            s.derniere_observation_poste = $ts,
            s.sources = [x IN coalesce(s.sources, []) WHERE x <> "poste"] + ["poste"]
        MERGE (h)-[:EXPOSES]->(s)
    """, ip=evt.get("poste_ip") or evt["poste"], poste=evt["poste"],
         port=evt["serveur_port"], transport=evt["transport"], paquet=evt.get("paquet"),
         commande=evt.get("commande"), expose=evt.get("expose_reseau", False),
         ts=evt["timestamp"])


def traiter_serveur_fusionne(tx, evt):
    """M9.5 : résultat de la fusion des vues (analyzer/fusion.py).

    Serveur interne : propriétés de fusion posées sur le MCPServer (adresse,
    port). Serveur PUBLIC vu par son nom : nœud distinct ServeurMCPExterne, car
    plusieurs services publics peuvent partager une adresse (hébergeur, CDN)."""
    sources = sorted(evt["sources"])
    if evt["cle"].startswith("nom:"):
        tx.run("""
            MERGE (e:ServeurMCPExterne {nom: $nom})
            SET e.sources = $sources, e.confiance = $confiance,
                e.corrobore = $corrobore, e.ip_observee = $ip
        """, nom=evt["cle"][4:], sources=sources, confiance=evt["confiance"],
             corrobore=evt["corrobore"], ip=evt.get("serveur_ip"))
        return
    tx.run("""
        MERGE (s:MCPServer {ip: $ip, port: $port})
        SET s.sources = $sources, s.confiance = $confiance,
            s.corrobore = $corrobore, s.noms = $noms,
            s.exposition = $exposition, s.authentification_fusion = $auth
    """, ip=evt["serveur_ip"], port=evt["serveur_port"], sources=sources,
         confiance=evt["confiance"], corrobore=evt["corrobore"], noms=evt["noms"],
         exposition=evt["exposition"], auth=evt["authentification"])


def decision_marquage(alerte):
    """M9.7 : que faire du serveur pour cet ÉVÉNEMENT brut ? Décision tirée de
    constats.classer (source UNIQUE du principe), plus de règle locale :
      "marquer"  : faiblesse confirmée (catégorie « constat ») ;
      "protege"  : le serveur a exigé une authentification (401/403) ;
      None       : rien (alerte client, inventaire non conclusif).
    Avant M9.7, une ERREUR (404) sur AUTH_ABSENTE marquait le serveur
    vulnérable : contraire au principe (aucun succès observé)."""
    v = cst.classer(alerte)
    if v is None:
        return None
    if v[0] == "SERVEUR_PROTEGE":
        return "protege"
    return "marquer" if cst.PROBLEMES[v[0]][0] == "constat" else None


def proprietes_constat(c):
    """Constat -> propriétés Neo4j (scalaires ou listes de scalaires ; les
    dictionnaires imbriqués partent en texte JSON)."""
    p = {k: v for k, v in c.items()
         if isinstance(v, (str, int, float, bool)) or v is None
         or (isinstance(v, list) and all(isinstance(x, (str, int, float)) for x in v))}
    for k in ("methodes", "evenements_bruts", "preuves", "identite", "vulnerabilites"):   # 9B.5, 9B.1
        p[k] = json.dumps(c.get(k), ensure_ascii=False)
    return p


def traiter_constat(tx, c):
    """M9.7 : un nœud Constat par (catégorie, problème, cible).
    Constat ou inventaire d'un serveur : (MCPServer)-[:A_POUR_CONSTAT]->(Constat).
    Alerte client : (Host client)-[:A_POUR_ALERTE]->(Constat)-[:VISE]->(MCPServer).
    Serveur public vu par son nom : (ServeurMCPExterne)."""
    props = proprietes_constat(c)
    tx.run("MERGE (k:Constat {id: $id}) SET k += $p", id=c["id"], p=props)
    if c["rattachement"] == "client":
        tx.run("""MERGE (h:Host {ip: $ip}) WITH h
                  MATCH (k:Constat {id: $id}) MERGE (h)-[:A_POUR_ALERTE]->(k)""",
               ip=c["cible"], id=c["id"])
        for srv in c["serveurs"]:
            ip, _, port = srv.rpartition(":")
            if ip and port.isdigit():
                tx.run("""MATCH (k:Constat {id: $id}), (s:MCPServer {ip: $ip, port: $port})
                          MERGE (k)-[:VISE]->(s)""", id=c["id"], ip=ip, port=int(port))
        return
    ip, _, port = str(c["cible"]).rpartition(":")
    if ip and port.isdigit():
        tx.run("""MERGE (s:MCPServer {ip: $ip, port: $port})
                  WITH s MATCH (k:Constat {id: $id}) MERGE (s)-[:A_POUR_CONSTAT]->(k)""",
               ip=ip, port=int(port), id=c["id"])
        if c["probleme"] == "VERSION_VULNERABLE_CONNUE":
            # 9B.1 : seules les vulnérabilités d'un produit IDENTIFIÉ entrent dans
            # s.vulnerabilites (CVE si la fiche en a, sinon identifiant OSV).
            ids = sorted({x for v in c.get("vulnerabilites") or []
                          for x in ([a for a in v["alias"] if a.startswith("CVE-")] or [v["id"]])})
            tx.run("""MATCH (s:MCPServer {ip: $ip, port: $port})
                      SET s.vulnerabilites = [x IN coalesce(s.vulnerabilites, []) WHERE NOT x IN $ids] + $ids""",
                   ip=ip, port=int(port), ids=ids)
        if c["probleme"] == "ACCES_SANS_AUTH":
            # L20 : un passage précédent l'avait peut-être noté « protégé » ; il ne l'est plus.
            tx.run("MATCH (s:MCPServer {ip: $ip, port: $port}) SET s.protege = false",
                   ip=ip, port=int(port))
        if c["probleme"] == "SERVEUR_PROTEGE":
            # M9.7 : serveur noté « protégé » dans l'inventaire (aucune requête
            # sans jeton réussie, sinon cette entrée n'existe pas).
            tx.run("MATCH (s:MCPServer {ip: $ip, port: $port}) SET s.protege = true",
                   ip=ip, port=int(port))
    else:
        tx.run("""MERGE (e:ServeurMCPExterne {nom: $nom})
                  WITH e MATCH (k:Constat {id: $id}) MERGE (e)-[:A_POUR_CONSTAT]->(k)""",
               nom=str(c["cible"]), id=c["id"])


TRAITEMENTS_GRAPHE = {
    "AGENT_CONNECTE":  traiter_agent_connecte,
    "OUTIL_EXPOSE":    traiter_outil_expose,
    "OUTIL_INVOQUE":   traiter_outil_invoque,
    "SERVEUR_OBSERVE": traiter_serveur_observe,
    "CONFIG_MCP_POSTE": traiter_config_poste,          # M9.3 (osquery)
    "SERVEUR_POSTE_OBSERVE": traiter_serveur_poste,    # M9.3 (osquery)
    "SERVEUR_FUSIONNE": traiter_serveur_fusionne,      # M9.5 (fusion des vues)
}


# ---------------------------------------------------------------------------
# Résumé enrichi
# ---------------------------------------------------------------------------

def afficher_resume(session):
    print("\n" + "=" * 68)
    print("  RÉSUMÉ DU GRAPHE NEO4J, MCP-RachiDAR (Host/Server/Tool/Agent)")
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

    # M10.3 : l'interface web de Neo4j (7474) est coupée ; la carte est celle du tableau de bord.
    print("\n  Carte du graphe : tableau de bord, http://127.0.0.1:5000")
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
    chemin_alertes = Path(sys.argv[1]) if len(sys.argv) > 1 else Path("logs/mcp-rachidar.log")
    chemin_graphe  = Path(sys.argv[2]) if len(sys.argv) > 2 else Path("logs/mcp-graph.log")

    if not PASSWORD:
        sys.exit("[ERREUR] NEO4J_PASSWORD absent : le définir dans .env (voir .env.example)")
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
                # M9.7 : l'événement brut reste tracé (nœud Alerte ci-dessus,
                # pour l'enquête) ; le serveur n'est marqué vulnérable que si le
                # PRINCIPE (constats.classer) y voit une faiblesse confirmée.
                decision = decision_marquage(alerte)
                if traitement and decision == "marquer":
                    session.execute_write(traitement, alerte)
                # « protege » n'est PAS posé ici, événement par événement : un
                # serveur n'est protégé que si aucune requête sans jeton n'y a
                # réussi, ce que seule la vue d'ensemble (constats) sait dire.

            for evt in evenements:
                traitement = TRAITEMENTS_GRAPHE.get(evt["evenement"])
                if traitement:
                    session.execute_write(traitement, evt)

            # M9.7 : ce que l'analyste voit, ce sont les CONSTATS.
            for c in cst.construire(alertes, evenements):
                session.execute_write(traiter_constat, c)

        print("[COUCHE 4] Peuplement terminé.")

        with driver.session() as session:
            afficher_resume(session)

    finally:
        driver.close()


if __name__ == "__main__":
    main()
