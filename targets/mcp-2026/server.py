"""
Cible target-mcp-2026 : serveur MCP officiel (SDK Python mcp 2.3.0).

Sert à la fois la révision 2026-07-28 (requêtes sans état, métadonnées par
requête) et l'ancienne époque (poignée de main initialize) : c'est le
comportement "double époque" par défaut du SDK v2. Le labo peut ainsi
produire, sur le même serveur, les deux formes de trafic que la sonde doit
reconnaître.

Volontairement SANS authentification (la spécification la recommande sans
l'imposer) : la règle AUTH_ABSENTE doit la signaler.
"""

from mcp.server import MCPServer
from mcp.server.transport_security import TransportSecuritySettings

# Écoute sur toutes les interfaces DU CONTENEUR, seul moyen d'être joint par
# les autres conteneurs du réseau mcp-sentinel-net. Le port n'est publié sur
# l'hôte que sur 127.0.0.1 (docker-compose.yml).
#
# Protection contre le rebinding DNS gardée active, avec une liste blanche
# explicite : sans transport_security, le SDK la désactive dès que l'hôte
# d'écoute n'est pas localhost (documentation "Deploy & scale").
securite = TransportSecuritySettings(
    enable_dns_rebinding_protection=True,
    allowed_hosts=["localhost", "localhost:*", "127.0.0.1", "127.0.0.1:*",
                   "sentinel-target-mcp-2026", "sentinel-target-mcp-2026:*"],
)

mcp = MCPServer("sentinel-target-mcp-2026")


@mcp.tool()
def echo(message: str) -> str:
    """Renvoie le message reçu."""
    return message


@mcp.tool()
def lire_capteur(identifiant: str) -> str:
    """Lit la valeur (fictive) d'un capteur industriel."""
    # Valeur fixe : la cible n'a accès à aucun système réel.
    return f"capteur {identifiant} : 21.5"


if __name__ == "__main__":
    mcp.run(transport="streamable-http", host="0.0.0.0", port=6400,
            transport_security=securite)
