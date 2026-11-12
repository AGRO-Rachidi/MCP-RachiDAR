#!/usr/bin/env python3
"""
Serveur d'autorisation OAuth MINIMAL du laboratoire (M9.7, scénario OAuth).

Écrit par nous, bibliothèque standard seulement, pour LE LABO uniquement : il
permet au vrai client officiel (SDK Python mcp 2.3.0, ClientCredentialsOAuthProvider)
de suivre le parcours d'autorisation MCP complet contre un vrai serveur MCP
officiel protégé. Ce n'est PAS un serveur d'autorisation de production.

Ce qu'il sert :
  GET  /.well-known/oauth-authorization-server   métadonnées RFC 8414
  POST /token                                      grant_type=client_credentials
Le jeton est un JWT HS256 (en-tête, charge utile, signature HMAC-SHA256),
d'audience = la ressource demandée (paramètre « resource », RFC 8707), valable
300 s. Le secret client et la clé de signature arrivent par variables
d'environnement, tirées au hasard à chaque exécution : rien n'est versionné.
Chaque délivrance de jeton est journalisée SANS le jeton ni le secret.

Variables : AS_EMETTEUR (ex. http://sentinel-as-labo:9000), AS_CLIENT_ID,
AS_CLIENT_SECRET, AS_CLE_JWT, AS_PORT (défaut 9000).
"""

import base64
import hashlib
import hmac
import json
import os
import sys
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs

# Configuration lue AU LANCEMENT (bloc __main__), pas à l'import : la CI importe
# tous les modules du dépôt (tests/test_imports_tous_modules.py) sans ces
# variables. Une variable manquante fait toujours échouer le démarrage.
EMETTEUR = CLIENT_ID = CLIENT_SECRET = CLE = None
DUREE = 300


def b64(octets):
    return base64.urlsafe_b64encode(octets).rstrip(b"=").decode()


def jwt_hs256(charge):
    tete = b64(json.dumps({"alg": "HS256", "typ": "JWT"}, separators=(",", ":")).encode())
    corps = b64(json.dumps(charge, separators=(",", ":")).encode())
    signature = hmac.new(CLE, f"{tete}.{corps}".encode(), hashlib.sha256).digest()
    return f"{tete}.{corps}.{b64(signature)}"


def journal(**champs):
    print(json.dumps({"ts": time.time(), **champs}, ensure_ascii=False), flush=True)


class AS(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def _json(self, code, objet):
        corps = json.dumps(objet).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Cache-Control", "no-store")
        self.send_header("Content-Length", str(len(corps)))
        self.end_headers()
        self.wfile.write(corps)

    def do_GET(self):
        if self.path.split("?")[0] == "/.well-known/oauth-authorization-server":
            return self._json(200, {
                "issuer": EMETTEUR,
                # Exigé par le modèle du SDK (RFC 8414) ; le flux par code
                # d'autorisation n'est PAS servi ici (aucun navigateur).
                "authorization_endpoint": f"{EMETTEUR}/authorize",
                "token_endpoint": f"{EMETTEUR}/token",
                "grant_types_supported": ["client_credentials"],
                "token_endpoint_auth_methods_supported": ["client_secret_basic",
                                                          "client_secret_post"],
                "response_types_supported": ["code"],
                "scopes_supported": ["mcp:lire"],
            })
        self._json(404, {"error": "not_found"})

    def do_POST(self):
        if self.path.split("?")[0] != "/token":
            return self._json(404, {"error": "not_found"})
        n = int(self.headers.get("Content-Length") or 0)
        form = {k: v[0] for k, v in parse_qs(self.rfile.read(n).decode()).items()}
        cid, secret = form.get("client_id"), form.get("client_secret")
        auth = self.headers.get("Authorization", "")
        if auth.startswith("Basic "):
            try:
                cid, _, secret = base64.b64decode(auth[6:]).decode().partition(":")
            except ValueError:
                cid = secret = None
        # Comparaison à temps constant : pas d'indice par la durée de réponse.
        if not (cid == CLIENT_ID and secret and hmac.compare_digest(secret, CLIENT_SECRET)):
            journal(evenement="jeton_refuse", client_id=cid, motif="identifiants invalides")
            return self._json(401, {"error": "invalid_client"})
        if form.get("grant_type") != "client_credentials":
            return self._json(400, {"error": "unsupported_grant_type"})
        ressource = form.get("resource")
        if not ressource:
            return self._json(400, {"error": "invalid_target"})
        maintenant = int(time.time())
        jeton = jwt_hs256({"iss": EMETTEUR, "sub": cid, "aud": ressource, "iat": maintenant,
                           "exp": maintenant + DUREE, "scope": form.get("scope") or "mcp:lire",
                           "client_id": cid})
        journal(evenement="jeton_delivre", client_id=cid, audience=ressource, duree_s=DUREE)
        self._json(200, {"access_token": jeton, "token_type": "Bearer", "expires_in": DUREE,
                         "scope": form.get("scope") or "mcp:lire"})


if __name__ == "__main__":
    EMETTEUR = os.environ["AS_EMETTEUR"].rstrip("/")
    CLIENT_ID = os.environ["AS_CLIENT_ID"]
    CLIENT_SECRET = os.environ["AS_CLIENT_SECRET"]
    CLE = os.environ["AS_CLE_JWT"].encode()
    port = int(os.environ.get("AS_PORT", "9000"))
    journal(evenement="demarrage", emetteur=EMETTEUR, port=port)
    ThreadingHTTPServer(("0.0.0.0", port), AS).serve_forever()
    sys.exit(0)
