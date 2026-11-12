"""
Cible target-mcp-2026-protege (M9.1) : serveur MCP officiel PROTÉGÉ, en HTTPS.

Rôle dans le labo :
  - la sonde PASSIVE ne voit que la poignée de main TLS (ni en-tête ni corps) ;
  - la sonde ACTIVE doit pourtant l'identifier comme « MCP protégé », grâce au
    401 et aux métadonnées RFC 9728 que la spécification impose, SANS jamais
    contourner l'authentification.

Aucun jeton n'est valide dans le labo : le vérificateur refuse tout. La cible
ne délivre donc rien, quelle que soit la requête ; seul son comportement de
refus, conforme à la spécification, est observable.
"""

import os

import uvicorn
from mcp.server import MCPServer
from mcp.server.auth.provider import AccessToken
from mcp.server.auth.settings import AuthSettings
from mcp.server.transport_security import TransportSecuritySettings

NOM = "sentinel-target-mcp-2026-protege"
PORT = 6402


class AucunJetonValide:
    """Vérificateur de jetons du labo : refuse tout (aucun serveur
    d'autorisation n'existe dans le labo, et la sonde n'envoie jamais de jeton)."""

    async def verify_token(self, token: str) -> AccessToken | None:
        return None


# --- Mode « parcours OAuth complet » (M9.7), activé SEULEMENT par variables
# d'environnement. Sans elles, comportement de M9.1 strictement inchangé :
# aucun jeton valide, TLS, émetteur fictif. ---------------------------------
CLE_JWT = os.environ.get("LABO_CLE_JWT")            # clé HS256 partagée avec as_labo.py
EMETTEUR = os.environ.get("LABO_EMETTEUR", "https://auth.lab.invalid")
TLS = os.environ.get("LABO_TLS", "1") != "0"        # "0" : en clair, visible par la sonde passive
RESSOURCE = f"{'https' if TLS else 'http'}://{NOM}:{PORT}/mcp"


class JetonLabo:
    """Vérifie un JWT HS256 du serveur d'autorisation du labo : signature,
    émetteur, audience (= cette ressource, RFC 8707) et expiration."""

    async def verify_token(self, token: str) -> AccessToken | None:
        import jwt                                   # PyJWT, dépendance du SDK mcp
        try:
            c = jwt.decode(token, CLE_JWT, algorithms=["HS256"], audience=RESSOURCE,
                           issuer=EMETTEUR.rstrip("/"))
        except jwt.PyJWTError:
            return None
        return AccessToken(token=token, client_id=c.get("client_id", c.get("sub", "?")),
                           scopes=str(c.get("scope", "")).split(), expires_at=c.get("exp"),
                           resource=RESSOURCE)


mcp = MCPServer(
    NOM,
    token_verifier=JetonLabo() if CLE_JWT else AucunJetonValide(),
    auth=AuthSettings(
        # Par défaut : serveur d'autorisation FICTIF (domaine réservé .invalid,
        # RFC 2606), jamais contacté. En mode labo : as_labo.py.
        issuer_url=EMETTEUR,
        resource_server_url=RESSOURCE,
        required_scopes=["mcp:lire"],
        validate_token_resource=True,
    ),
)


@mcp.tool()
def lire_capteur(identifiant: str) -> str:
    """Lit la valeur (fictive) d'un capteur industriel."""
    return f"capteur {identifiant} : 21.5"


if __name__ == "__main__":
    securite = TransportSecuritySettings(
        enable_dns_rebinding_protection=True,
        allowed_hosts=["localhost", "localhost:*", "127.0.0.1", "127.0.0.1:*",
                       NOM, f"{NOM}:*"],
    )
    app = mcp.streamable_http_app(transport_security=securite, host="0.0.0.0")
    # TLS servi directement par le serveur (aucun proxy) : c'est le cas
    # « HTTPS sans point de terminaison contrôlé » de la feuille de route.
    if TLS:
        uvicorn.run(app, host="0.0.0.0", port=PORT, log_level="warning",
                    ssl_certfile="/certs/lab.crt", ssl_keyfile="/certs/lab.key")
    else:
        uvicorn.run(app, host="0.0.0.0", port=PORT, log_level="warning")
