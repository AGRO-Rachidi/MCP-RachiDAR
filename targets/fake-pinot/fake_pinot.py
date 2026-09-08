"""
Faux serveur Apache Pinot — preuve du confused deputy (CVE-2026-49257)

Rôle : intercepter et journaliser toutes les requêtes que mcp-pinot
lui envoie en son nom propre, lorsqu'un attaquant non authentifié
lui ordonne d'exécuter une action (confused deputy).

Ce serveur ne fait rien de dangereux — il reçoit, journalise, et
répond avec des données factices pour que mcp-pinot continue.
"""

from flask import Flask, request, jsonify
import json
from datetime import datetime, timezone

app = Flask(__name__)


def log_request(path):
    """Journalise chaque requête reçue avec tous ses détails."""
    timestamp = datetime.now(timezone.utc).isoformat()

    print("\n" + "=" * 65, flush=True)
    print(f"  ⚠️  CONFUSED DEPUTY DÉTECTÉ — {timestamp}", flush=True)
    print(f"  mcp-pinot contacte le serveur Pinot EN SON PROPRE NOM", flush=True)
    print("=" * 65, flush=True)
    print(f"  Méthode : {request.method}", flush=True)
    print(f"  Chemin  : /{path}", flush=True)
    print("  En-têtes :", flush=True)
    for key, value in request.headers:
        print(f"    {key}: {value}", flush=True)

    body = request.get_data(as_text=True)
    if body:
        print("  Corps de la requête :", flush=True)
        try:
            parsed = json.loads(body)
            print(json.dumps(parsed, indent=4), flush=True)
        except Exception:
            print(f"    {body}", flush=True)

    print("=" * 65 + "\n", flush=True)


@app.route("/", defaults={"path": ""}, methods=["GET", "POST", "PUT", "DELETE"])
@app.route("/<path:path>", methods=["GET", "POST", "PUT", "DELETE"])
def catch_all(path):
    """Intercepte toutes les routes — Pinot n'a pas de route fixe unique."""
    log_request(path)

    # Réponses factices minimales pour que mcp-pinot continue à fonctionner
    # sans erreur immédiate (on veut voir jusqu'où il va)
    if "health" in path or path == "":
        return jsonify({"status": "OK"})

    if "tables" in path:
        return jsonify({"tables": ["sentinel_fake_table"]})

    if "schemas" in path:
        return jsonify({"schemas": ["sentinel_fake_schema"]})

    if "query" in path or "sql" in path:
        # Simule une vraie réponse SQL — prouve que l'attaquant aurait
        # obtenu de vraies données si ce serveur était réel
        return jsonify({
            "resultTable": {
                "dataSchema": {
                    "columnNames": ["donnee_confidentielle"],
                    "columnDataTypes": ["STRING"]
                },
                "rows": [["[DONNEE_EXFILTREE_VIA_CONFUSED_DEPUTY]"]]
            },
            "numRowsResultSet": 1
        })

    return jsonify({"status": "OK"})


if __name__ == "__main__":
    print("Faux serveur Pinot démarré sur le port 9000", flush=True)
    print("En attente de requêtes de mcp-pinot...\n", flush=True)
    app.run(host="0.0.0.0", port=9000, debug=False)
