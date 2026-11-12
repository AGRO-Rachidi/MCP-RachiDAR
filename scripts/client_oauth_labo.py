"""
Client officiel qui suit le parcours d'autorisation MCP COMPLET (M9.7).

SDK Python mcp 2.3.0 : ClientCredentialsOAuthProvider (machine à machine). Le
parcours : requête SANS jeton -> 401 (WWW-Authenticate, resource_metadata) ->
métadonnées de la ressource (RFC 9728) -> métadonnées du serveur
d'autorisation (RFC 8414) -> jeton (client_credentials, resource) -> requêtes
AVEC jeton. Puis liste des outils et un appel. Trafic GÉNÉRÉ PAR NOUS.
Usage : python client_oauth_labo.py <url_mcp> <emetteur> <client_id> <secret> <sortie.json>
"""

import asyncio
import json
import sys


class Memoire:
    """Stockage des jetons en mémoire (rien sur disque)."""

    def __init__(self):
        self.jetons = self.client = None

    async def get_tokens(self):
        return self.jetons

    async def set_tokens(self, jetons):
        self.jetons = jetons

    async def get_client_info(self):
        return self.client

    async def set_client_info(self, info):
        self.client = info


async def principal(url, emetteur, cid, secret):
    import httpx2
    from mcp import Client
    from mcp.client.auth.extensions.client_credentials import ClientCredentialsOAuthProvider
    from mcp.client.streamable_http import streamable_http_client
    fournisseur = ClientCredentialsOAuthProvider(
        server_url=url, storage=Memoire(), client_id=cid, client_secret=secret,
        scope="mcp:lire", issuer=emetteur)
    async with httpx2.AsyncClient(auth=fournisseur, timeout=30) as http:
        async with Client(streamable_http_client(url, http_client=http), mode="auto") as c:
            outils = await c.list_tools()
            appel = await c.call_tool("lire_capteur", {"identifiant": "T-7"})
            return {"ok": True, "version": c.protocol_version,
                    "outils": [o.name for o in outils.tools],
                    "appel": str(appel.content[0].text if appel.content else "")[:80]}


if __name__ == "__main__":
    url, emetteur, cid, secret, sortie = sys.argv[1:6]
    try:
        res = asyncio.run(principal(url, emetteur, cid, secret))
    except Exception as exc:
        res = {"ok": False, "erreur": f"{type(exc).__name__}: {exc}"[:400]}
    json.dump(res, open(sortie, "w"), ensure_ascii=False)
    print(json.dumps(res, ensure_ascii=False))
