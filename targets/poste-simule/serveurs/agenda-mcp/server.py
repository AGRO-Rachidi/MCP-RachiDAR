"""Serveur MCP HTTP du poste simulé (SDK officiel). L'adresse d'écoute est un
argument : 0.0.0.0 (toutes les interfaces, joignable du réseau) ou 127.0.0.1.
Usage : python server.py <adresse> <port> [--api-key X]   (X : faux secret de
test, pour vérifier que l'inventaire ne le recopie jamais)."""
import sys

from mcp.server import MCPServer
from mcp.server.transport_security import TransportSecuritySettings

mcp = MCPServer("agenda-mcp")


@mcp.tool()
def lire_agenda(jour: str) -> str:
    """Agenda fictif."""
    return f"agenda {jour} : libre"


if __name__ == "__main__":
    adresse, port = sys.argv[1], int(sys.argv[2])
    mcp.run(transport="streamable-http", host=adresse, port=port,
            transport_security=TransportSecuritySettings(
                enable_dns_rebinding_protection=True,
                allowed_hosts=["localhost:*", "127.0.0.1:*"]))
