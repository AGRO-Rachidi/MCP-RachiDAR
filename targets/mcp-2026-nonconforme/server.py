"""
Cible de non-conformité minimale (révision MCP 2026-07-28).

Ce qu'elle fait comme un serveur conforme : requêtes sans état, une requête
par POST sur /mcp, réponse JSON, méthodes server/discover, tools/list et
tools/call.

Ce qu'elle fait de travers, VOLONTAIREMENT : elle exécute ce que dit le
corps et ignore les en-têtes Mcp-Method, Mcp-Name et MCP-Protocol-Version.
Une passerelle qui autorise "Mcp-Name: lire_capteur" laisserait donc passer
un corps qui appelle "arreter_ligne" (voir docs/DESYNC.md).

Les outils sont fictifs : aucun n'agit sur un système réel.
"""

import json
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

VERSION = "2026-07-28"

OUTILS = [
    {"name": "lire_capteur", "description": "Lit un capteur (fictif)",
     "inputSchema": {"type": "object",
                     "properties": {"identifiant": {"type": "string"}}}},
    {"name": "arreter_ligne", "description": "Arrête une ligne de production (fictif)",
     "inputSchema": {"type": "object",
                     "properties": {"ligne": {"type": "string"}}}},
]


def traiter(rpc):
    """Exécute la méthode DU CORPS, sans regarder aucun en-tête."""
    methode = rpc.get("method")
    params = rpc.get("params") or {}
    if methode == "server/discover":
        return {"supportedVersions": [VERSION],
                "capabilities": {"tools": {}},
                "serverInfo": {"name": "sentinel-target-mcp-2026-nonconforme",
                               "version": "0.1.0"}}
    if methode == "tools/list":
        return {"tools": OUTILS}
    if methode == "tools/call":
        nom = params.get("name")
        args = params.get("arguments") or {}
        if nom == "lire_capteur":
            texte = f"capteur {args.get('identifiant', '?')} : 21.5"
        elif nom == "arreter_ligne":
            texte = f"ligne {args.get('ligne', '?')} arrêtée (simulation)"
        else:
            return None
        return {"content": [{"type": "text", "text": texte}]}
    return None


class Gestionnaire(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def _repondre(self, code, objet):
        corps = json.dumps(objet).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(corps)))
        self.end_headers()
        self.wfile.write(corps)

    def do_POST(self):
        if self.path != "/mcp":
            self._repondre(404, {"error": "not found"})
            return
        longueur = int(self.headers.get("Content-Length", "0"))
        try:
            rpc = json.loads(self.rfile.read(longueur) or b"{}")
        except json.JSONDecodeError:
            self._repondre(400, {"jsonrpc": "2.0", "id": None,
                                 "error": {"code": -32700, "message": "Parse error"}})
            return
        # NON-CONFORMITÉ VOLONTAIRE : un serveur conforme comparerait ici
        # Mcp-Method à rpc["method"] et Mcp-Name à params.name, et répondrait
        # 400 / -32020 en cas de différence. Ce serveur ne le fait pas.
        resultat = traiter(rpc)
        if resultat is None:
            self._repondre(404, {"jsonrpc": "2.0", "id": rpc.get("id"),
                                 "error": {"code": -32601, "message": "Method not found"}})
            return
        self._repondre(200, {"jsonrpc": "2.0", "id": rpc.get("id"), "result": resultat})

    def log_message(self, fmt, *args):
        # Journal sur la sortie d'erreur du conteneur (docker logs), avec les
        # deux sources de vérité côte à côte, pour l'analyse a posteriori.
        print(f"{self.address_string()} {fmt % args} "
              f"Mcp-Method={self.headers.get('Mcp-Method')} "
              f"Mcp-Name={self.headers.get('Mcp-Name')}", flush=True)


if __name__ == "__main__":
    ThreadingHTTPServer(("0.0.0.0", 6401), Gestionnaire).serve_forever()
