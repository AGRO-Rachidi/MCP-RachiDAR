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


mcp = MCPServer(
    NOM,
    token_verifier=AucunJetonValide(),
    auth=AuthSettings(
        # Serveur d'autorisation FICTIF (domaine réservé .invalid, RFC 2606) :
        # il n'est jamais contacté, il figure seulement dans les métadonnées.
        issuer_url="https://auth.lab.invalid",
        resource_server_url=f"https://{NOM}:{PORT}/mcp",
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
    uvicorn.run(app, host="0.0.0.0", port=PORT, log_level="warning",
                ssl_certfile="/certs/lab.crt", ssl_keyfile="/certs/lab.key")
