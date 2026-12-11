#!/usr/bin/env python3
"""
MCP-RachiDAR : puits HTTP JSON-RPC minimal pour les négatifs confusables (M6.3).

Pourquoi : pour éprouver la confusabilité, la sonde n'inspecte que la REQUÊTE
(méthode et corps JSON-RPC). On n'a donc pas besoin d'un vrai serveur A2A ou
LSP qui TRAITE la requête ; il suffit d'un point d'arrivée HTTP qui l'accepte,
pour que le trafic client -> serveur soit capturable. Ce puits répond 200 avec
un résultat JSON-RPC trivial à tout POST, et sert une fiche d'agent factice sur
GET (chemin A2A /.well-known/agent-card.json). Il ne JOUE aucun rôle d'agent :
il ne sert qu'à recevoir des requêtes authentiques (A2A ou LSP) pour la mesure.

Usage (dans un conteneur jetable) : python3 -I scripts/sink_jsonrpc.py [port]
"""

import json
import sys
from http.server import BaseHTTPRequestHandler, HTTPServer


class Puits(BaseHTTPRequestHandler):
    def _repondre(self, charge):
        corps = json.dumps(charge).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(corps)))
        self.end_headers()
        self.wfile.write(corps)

    def do_GET(self):
        # Fiche d'agent A2A factice (le contenu importe peu : c'est la REQUÊTE
        # du client, pas cette réponse, que la sonde observe).
        self._repondre({"name": "puits", "version": "0", "protocolVersion": "0.3"})

    def do_POST(self):
        taille = int(self.headers.get("Content-Length", 0) or 0)
        _ = self.rfile.read(taille)  # lu puis ignoré : aucun traitement
        # Réponse JSON-RPC 2.0 triviale, sans id corrélé (puits neutre).
        self._repondre({"jsonrpc": "2.0", "id": None, "result": {}})

    def log_message(self, *a):
        pass  # pas de bruit sur stderr


if __name__ == "__main__":
    port = int(sys.argv[1]) if len(sys.argv) > 1 else 8900
    HTTPServer(("0.0.0.0", port), Puits).serve_forever()
