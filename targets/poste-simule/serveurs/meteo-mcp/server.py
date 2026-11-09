"""Serveur MCP STDIO du poste simulé (SDK officiel) : lancé par un client
local (comme Claude Desktop le fait), sans aucun port réseau."""
from mcp.server import MCPServer

mcp = MCPServer("meteo-mcp")


@mcp.tool()
def meteo(ville: str) -> str:
    """Météo fictive."""
    return f"{ville} : 18 degrés"


if __name__ == "__main__":
    mcp.run(transport="stdio")
