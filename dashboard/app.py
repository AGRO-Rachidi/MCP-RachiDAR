#!/usr/bin/env python3
"""
MCP-SENTINEL, Couche 5 : Dashboard SOAR (v2)

Améliorations v2 :
- Configuration centralisée via config.py (plus de credentials dans le code)
- Route /api/health : vérification santé du système
- Route /api/version : métadonnées de l'outil
- Route /api/export/alertes.csv : export CSV des alertes pour reproductibilité
- Route /api/cve/<cve_id> : détail d'une CVE avec lien NVD

Usage :
  cd ~/mcp-sentinel-lab
  python3 dashboard/app.py

Accès : http://localhost:5000
"""

import json
import csv
import io
from pathlib import Path
from flask import Flask, render_template, jsonify, request, Response
from neo4j import GraphDatabase
import docker as docker_lib

# Configuration centralisée, plus de valeurs hardcodées ici
import sys
sys.path.insert(0, str(Path(__file__).parent))
sys.path.insert(0, str(Path(__file__).parent.parent / "analyzer"))
from config import (
    NEO4J_URI, NEO4J_USER, NEO4J_PASSWORD,
    FLASK_HOST, FLASK_PORT, FLASK_DEBUG,
    LOG_ALERTES, LOG_GRAPHE, MAPPING_CONTENEURS,
    VERSION, NOM, DESCRIPTION, AUTEUR, INSTITUTION,
    DEPOT_GITHUB, DATE_BUILD, CVE_REFERENCES
)
# Agrégation des alertes (M6.7.2) : couche de présentation, hors détection.
import agregation as ag
# M9.7 : ce que l'analyste voit, ce sont les CONSTATS (un par serveur et
# problème, ou par poste client pour une intention malveillante refusée) ; les
# événements bruts restent consultables (/api/alertes) pour l'enquête.
import constats as cst

app = Flask(__name__)

ORDRE_SEVERITE = {"CRITIQUE": 0, "HAUTE": 1, "MOYENNE": 2, "BASSE": 3}


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def neo4j_driver():
    try:
        d = GraphDatabase.driver(NEO4J_URI, auth=(NEO4J_USER, NEO4J_PASSWORD))
        d.verify_connectivity()
        return d
    except Exception:
        return None


def docker_client():
    try:
        return docker_lib.from_env()
    except Exception:
        return None


def lire_alertes():
    if not LOG_ALERTES.exists():
        return []
    alertes = []
    try:
        with open(LOG_ALERTES, "r", encoding="utf-8") as f:
            for ligne in f:
                ligne = ligne.strip()
                if ligne:
                    try:
                        alertes.append(json.loads(ligne))
                    except json.JSONDecodeError:
                        pass
    except Exception:
        pass
    alertes.sort(key=lambda a: (
        ORDRE_SEVERITE.get(a.get("severite", ""), 99),
        a.get("timestamp", "")
    ), reverse=False)
    return alertes


def lire_graphe():
    """Événements de graphe (outils listés / appelés), pour les preuves des constats."""
    if not LOG_GRAPHE.exists():
        return []
    out = []
    try:
        with open(LOG_GRAPHE, "r", encoding="utf-8") as f:
            for ligne in f:
                try:
                    out.append(json.loads(ligne))
                except json.JSONDecodeError:
                    pass
    except Exception:
        pass
    return out


def lire_constats():
    return cst.construire(lire_alertes(), lire_graphe())


# ---------------------------------------------------------------------------
# Routes principales
# ---------------------------------------------------------------------------

@app.route("/")
def index():
    return render_template("index.html")


# ---------------------------------------------------------------------------
# API : santé du système
# ---------------------------------------------------------------------------

@app.route("/api/health")
def api_health():
    """
    Vérifie que tous les composants du système sont opérationnels.
    Utile pour un monitoring automatisé ou un script de démarrage.
    """
    sante = {
        "version": VERSION,
        "neo4j":   False,
        "log_alertes": LOG_ALERTES.exists(),
        "docker":  False
    }
    d = neo4j_driver()
    if d:
        sante["neo4j"] = True
        d.close()
    c = docker_client()
    if c:
        sante["docker"] = True
    sante["tout_ok"] = all([
        sante["neo4j"], sante["log_alertes"], sante["docker"]
    ])
    code = 200 if sante["tout_ok"] else 503
    return jsonify(sante), code


# ---------------------------------------------------------------------------
# API : version et métadonnées
# ---------------------------------------------------------------------------

@app.route("/api/version")
def api_version():
    return jsonify({
        "nom":         NOM,
        "version":     VERSION,
        "description": DESCRIPTION,
        "auteur":      AUTEUR,
        "institution": INSTITUTION,
        "depot":       DEPOT_GITHUB,
        "date_build":  DATE_BUILD,
        "cve_couvertes": list(CVE_REFERENCES.keys())
    })


# ---------------------------------------------------------------------------
# API : statistiques pour l'en-tête
# ---------------------------------------------------------------------------

@app.route("/api/stats")
def api_stats():
    stats = {
        "neo4j_ok": False,
        "serveurs": 0,
        "non_authentifies": 0,
        "non_inventories": 0,
        "alertes_critiques": 0,
        "alertes_hautes": 0
    }
    d = neo4j_driver()
    if d:
        stats["neo4j_ok"] = True
        try:
            with d.session() as s:
                r = s.run("""
                    MATCH (s:MCPServer)
                    RETURN
                        count(s) AS total,
                        count(CASE WHEN s.authentifie = false THEN 1 END) AS non_auth,
                        count(CASE WHEN s.inventorie  = false THEN 1 END) AS non_inv
                """).single()
                if r:
                    stats["serveurs"]         = r["total"]
                    stats["non_authentifies"] = r["non_auth"]
                    stats["non_inventories"]  = r["non_inv"]
        except Exception:
            pass
        finally:
            d.close()
    # M9.7 : comptes sur les CONSTATS et alertes client, pas sur les événements
    # bruts (un parcours OAuth normal ne compte plus comme une alerte).
    vus = [c for c in lire_constats() if c["categorie"] != "inventaire"]
    stats["alertes_critiques"] = sum(1 for c in vus if c["severite"] == "CRITIQUE")
    stats["alertes_hautes"] = sum(1 for c in vus if c["severite"] == "HAUTE")
    stats["constats"] = sum(1 for c in vus if c["categorie"] == "constat")
    stats["alertes_client"] = sum(1 for c in vus if c["categorie"] == "alerte_client")
    return jsonify(stats)


# ---------------------------------------------------------------------------
# API : inventaire
# ---------------------------------------------------------------------------

def duree_secondes(debut, fin):
    """Écart en secondes entre deux dates ISO 8601, ou None si inconnu."""
    from datetime import datetime
    try:
        return (datetime.fromisoformat(fin) - datetime.fromisoformat(debut)).total_seconds()
    except (TypeError, ValueError):
        return None


@app.route("/api/inventaire")
def api_inventaire():
    d = neo4j_driver()
    if not d:
        return jsonify({"erreur": "Neo4j indisponible", "serveurs": []})
    try:
        with d.session() as s:
            result = s.run("""
                MATCH (h:Host)-[:EXPOSES]->(srv:MCPServer)
                OPTIONAL MATCH (t:Tool)-[:RUNS_ON]->(srv)
                OPTIONAL MATCH (ag:Agent)-[:INVOKES]->(t)
                OPTIONAL MATCH (srv)-[:A_ALERTE]->(al:Alerte)
                RETURN
                    h.ip                          AS host_ip,
                    srv.ip                        AS ip,
                    srv.port                      AS port,
                    srv.authentifie               AS authentifie,
                    srv.inventorie                AS inventorie,
                    srv.vulnerable_dns_rebinding  AS vuln_dns,
                    srv.outils_exposes_sans_auth  AS outils_exposes,
                    srv.vulnerabilites            AS cves,
                    srv.statut                    AS statut,
                    srv.premiere_observation      AS premiere_obs,
                    srv.derniere_observation      AS derniere_obs,
                    srv.nb_observations           AS nb_obs,
                    srv.declare                   AS declare,
                    srv.versions_protocole        AS versions,
                    srv.desync_acceptee           AS desync,
                    collect(DISTINCT t.nom)       AS outils,
                    collect(DISTINCT ag.agent_id) AS agents,
                    count(DISTINCT al)            AS nb_alertes
            """)
            serveurs = []
            for r in result:
                ip, port = r["ip"], r["port"]
                serveurs.append({
                    "host_ip":        r["host_ip"],
                    "ip":             ip,
                    "port":           port,
                    "authentifie":    r["authentifie"],
                    "inventorie":     r["inventorie"],
                    "vuln_dns":       r["vuln_dns"],
                    "outils_exposes": r["outils_exposes"],
                    "cves":           r["cves"] or [],
                    "statut":         r["statut"] or "actif",
                    "outils":         [o for o in r["outils"] if o],
                    "agents":         [a for a in r["agents"] if a],
                    "nb_alertes":     r["nb_alertes"],
                    # Éphémérité : la durée de vie observée (dernière moins
                    # première observation) aide à repérer les serveurs qui
                    # apparaissent puis disparaissent (MCP09 Shadow MCP).
                    "premiere_obs":   r["premiere_obs"],
                    "derniere_obs":   r["derniere_obs"],
                    "duree_vie_s":    duree_secondes(r["premiere_obs"], r["derniere_obs"]),
                    "nb_obs":         r["nb_obs"] or 0,
                    "declare":        r["declare"],
                    "versions":       r["versions"] or [],
                    "desync":         bool(r["desync"]),
                    "conteneur":      MAPPING_CONTENEURS.get((ip, port))
                })
        return jsonify({"serveurs": serveurs})
    except Exception as e:
        return jsonify({"erreur": str(e), "serveurs": []})
    finally:
        d.close()


# ---------------------------------------------------------------------------
# API : alertes
# ---------------------------------------------------------------------------

@app.route("/api/alertes")
def api_alertes():
    filtre = request.args.get("severite", "").upper()
    alertes = lire_alertes()
    if filtre:
        alertes = [a for a in alertes if a.get("severite") == filtre]
    return jsonify({"alertes": alertes[:200]})


@app.route("/api/constats")
def api_constats():
    """M9.7 : CONSTATS (faiblesse confirmée d'un serveur), ALERTES CLIENT
    (intention malveillante refusée, rattachée au poste) et, sur demande
    (?inventaire=1), l'inventaire (INFO, aucune alerte). Filtre ?severite=."""
    filtre = request.args.get("severite", "").upper()
    voir_inv = request.args.get("inventaire") == "1"
    res = [c for c in lire_constats() if voir_inv or c["categorie"] != "inventaire"]
    if filtre:
        res = [c for c in res if c["severite"] == filtre]
    for c in res:
        c.pop("preuves", None)   # échantillon brut : sur /api/alertes
    return jsonify({"constats": res[:200], "evenements_bruts": len(lire_alertes())})


@app.route("/api/alertes_agregees")
def api_alertes_agregees():
    """Alertes AGRÉGÉES par (serveur, type, fenêtre de temps) : une entrée avec
    compteur, première et dernière occurrence. Le détail par requête reste sur
    /api/alertes. Fenêtre configurable (secondes) via ?fenetre=N (défaut 60).
    Sur du volume, cela réduit fortement le nombre de lignes à lire (M6.7.2)."""
    try:
        fenetre = int(request.args.get("fenetre", ag.FENETRE_DEFAUT))
    except ValueError:
        fenetre = ag.FENETRE_DEFAUT
    brutes = lire_alertes()
    # M9.7 : l'agrégation présente des CONSTATS par fenêtre de temps (plus des
    # événements bruts) ; le détail par requête reste sur /api/alertes.
    vue = ag.agreger_constats(brutes, lire_graphe(), fenetre_s=fenetre)
    return jsonify({"fenetre_s": fenetre, "alertes_brutes": len(brutes),
                    "groupes": len(vue), "constats": vue[:200]})


# ---------------------------------------------------------------------------
# API : export CSV des alertes
# ---------------------------------------------------------------------------

@app.route("/api/export/alertes.csv")
def export_alertes_csv():
    """
    Exporte toutes les alertes au format CSV.
    Permet à un analyste de partager les résultats, d'alimenter un rapport
    ou d'importer dans un tableur. Indispensable pour la reproductibilité.
    """
    alertes = lire_alertes()
    sortie = io.StringIO()
    champs = [
        "timestamp", "type", "cve", "severite", "resultat", "code_http",
        "serveur_ip", "serveur_port", "client_ip", "client_port",
        "methode", "detail"
    ]
    writer = csv.DictWriter(sortie, fieldnames=champs, extrasaction="ignore")
    writer.writeheader()
    writer.writerows(alertes)
    return Response(
        sortie.getvalue(),
        mimetype="text/csv",
        headers={
            "Content-Disposition":
                f"attachment; filename=mcp-sentinel-alertes.csv"
        }
    )


# ---------------------------------------------------------------------------
# API : détail d'une CVE
# ---------------------------------------------------------------------------

@app.route("/api/cve/<cve_id>")
def api_cve(cve_id):
    cve = CVE_REFERENCES.get(cve_id.upper())
    if not cve:
        return jsonify({"erreur": f"CVE {cve_id} non référencée dans MCP-SENTINEL"}), 404
    return jsonify({"cve_id": cve_id.upper(), **cve})


# ---------------------------------------------------------------------------
# API : graphe (format vis.js)
# ---------------------------------------------------------------------------

@app.route("/api/graphe")
def api_graphe():
    d = neo4j_driver()
    if not d:
        return jsonify({"nodes": [], "edges": []})
    try:
        with d.session() as s:
            result = s.run("""
                MATCH (h:Host)-[:EXPOSES]->(srv:MCPServer)
                OPTIONAL MATCH (t:Tool)-[:RUNS_ON]->(srv)
                OPTIONAL MATCH (ag:Agent)-[:INVOKES]->(t)
                RETURN h, srv, t, ag
            """)
            nodes, edges, edge_ids = {}, [], set()

            for r in result:
                h, srv = r["h"], r["srv"]
                hid = f"Host_{h['ip']}"
                if hid not in nodes:
                    nodes[hid] = {
                        "id": hid, "label": h["ip"],
                        "group": "Host",
                        "title": f"Machine hôte : {h['ip']}"
                    }
                sid = f"MCP_{srv['ip']}_{srv['port']}"
                if sid not in nodes:
                    auth = srv.get("authentifie")
                    cves = ", ".join(srv.get("vulnerabilites") or []) or "Aucune"
                    nodes[sid] = {
                        "id": sid,
                        "label": f"{srv['ip']}:{srv['port']}",
                        "group": "MCPServer_vuln" if not auth else "MCPServer_ok",
                        "title": (
                            f"Serveur MCP\nAuth : {'OUI' if auth else 'NON ⚠️'}\n"
                            f"Statut : {srv.get('statut','actif')}\nCVE : {cves}"
                        )
                    }
                eid = f"e_{hid}_{sid}"
                if eid not in edge_ids:
                    edges.append({"from": hid, "to": sid,
                                  "label": "EXPOSES", "arrows": "to"})
                    edge_ids.add(eid)

                t = r["t"]
                if t:
                    tid = f"Tool_{t['nom']}_{srv['ip']}_{srv['port']}"
                    if tid not in nodes:
                        nodes[tid] = {
                            "id": tid, "label": t["nom"],
                            "group": "Tool",
                            "title": f"Outil : {t['nom']}\n{t.get('description','')}"
                        }
                    eid2 = f"e_{tid}_{sid}"
                    if eid2 not in edge_ids:
                        edges.append({"from": tid, "to": sid,
                                      "label": "RUNS_ON", "arrows": "to"})
                        edge_ids.add(eid2)

                    ag = r["ag"]
                    if ag:
                        aid = f"Agent_{ag['agent_id']}"
                        if aid not in nodes:
                            nodes[aid] = {
                                "id": aid,
                                "label": ag.get("nom", ag["agent_id"]),
                                "group": "Agent",
                                "title": (
                                    f"Agent IA : {ag.get('nom','?')}\n"
                                    f"Version : {ag.get('version','?')}"
                                )
                            }
                        eid3 = f"e_{aid}_{tid}"
                        if eid3 not in edge_ids:
                            edges.append({"from": aid, "to": tid,
                                          "label": "INVOKES", "arrows": "to"})
                            edge_ids.add(eid3)

        return jsonify({"nodes": list(nodes.values()), "edges": edges})
    except Exception as e:
        return jsonify({"erreur": str(e), "nodes": [], "edges": []})
    finally:
        d.close()


# ---------------------------------------------------------------------------
# API SOAR
# ---------------------------------------------------------------------------

@app.route("/api/soar/surveiller", methods=["POST"])
def soar_surveiller():
    data = request.json or {}
    ip, port = data.get("ip"), int(data.get("port", 0))
    d = neo4j_driver()
    if not d:
        return jsonify({"succes": False, "message": "Neo4j indisponible."})
    try:
        with d.session() as s:
            s.run("""
                MATCH (srv:MCPServer {ip: $ip, port: $port})
                SET srv.surveillance_renforcee = true, srv.statut = "surveille"
            """, ip=ip, port=port)
        return jsonify({
            "succes": True,
            "message": f"Serveur {ip}:{port} ajouté à la surveillance renforcée."
        })
    except Exception as e:
        return jsonify({"succes": False, "message": str(e)})
    finally:
        d.close()


@app.route("/api/soar/isoler", methods=["POST"])
def soar_isoler():
    data = request.json or {}
    ip, port = data.get("ip"), int(data.get("port", 0))
    conteneur = MAPPING_CONTENEURS.get((ip, port))
    if not conteneur:
        return jsonify({
            "succes": False,
            "message": (
                f"Aucun conteneur connu pour {ip}:{port}. "
                "Action manuelle requise sur le pare-feu réseau."
            )
        })
    client = docker_client()
    if not client:
        return jsonify({
            "succes": False,
            "message": "Docker inaccessible. Vérifiez /var/run/docker.sock."
        })
    try:
        container = client.containers.get(conteneur)
        container.stop(timeout=5)
        d = neo4j_driver()
        if d:
            try:
                with d.session() as s:
                    s.run("""
                        MATCH (srv:MCPServer {ip: $ip, port: $port})
                        SET srv.statut = "isole"
                    """, ip=ip, port=port)
            finally:
                d.close()
        return jsonify({
            "succes": True,
            "message": (
                f"Conteneur '{conteneur}' arrêté. "
                f"Serveur {ip}:{port} isolé du réseau."
            )
        })
    except docker_lib.errors.NotFound:
        return jsonify({
            "succes": False,
            "message": f"Conteneur '{conteneur}' introuvable ou déjà arrêté."
        })
    except Exception as e:
        return jsonify({"succes": False, "message": str(e)})


@app.route("/api/soar/inventorier", methods=["POST"])
def soar_inventorier():
    data = request.json or {}
    ip, port = data.get("ip"), int(data.get("port", 0))
    d = neo4j_driver()
    if not d:
        return jsonify({"succes": False, "message": "Neo4j indisponible."})
    try:
        with d.session() as s:
            s.run("""
                MATCH (srv:MCPServer {ip: $ip, port: $port})
                SET srv.inventorie = true
            """, ip=ip, port=port)
        return jsonify({
            "succes": True,
            "message": f"Serveur {ip}:{port} enregistré dans l'inventaire officiel."
        })
    except Exception as e:
        return jsonify({"succes": False, "message": str(e)})
    finally:
        d.close()


# ---------------------------------------------------------------------------
# Point d'entrée
# ---------------------------------------------------------------------------

if __name__ == "__main__":
    print(f"[{NOM} v{VERSION}] Dashboard SOAR, http://{FLASK_HOST}:{FLASK_PORT}")
    print(f"[{NOM}] Neo4j  : {NEO4J_URI}")
    print(f"[{NOM}] Log    : {LOG_ALERTES}")
    app.run(host=FLASK_HOST, port=FLASK_PORT, debug=FLASK_DEBUG)
