# Vrai client MCP (SDK officiel Python "mcp", transport Streamable HTTP).
# Seconde implementation independante du client TS : meme scenario (session
# legitime initialize + tools/list + tools/call), pour montrer que la sonde
# detecte le trafic d'un VRAI client, quelle que soit la bibliotheque.
# Aucun code offensif : session normale vers une cible du lab.
import sys, asyncio
from mcp import ClientSession
from mcp.client.streamable_http import streamable_http_client

async def main():
    url = sys.argv[1]                       # http://cible:port/mcp
    outil = sys.argv[2] if len(sys.argv) > 2 else "echo"
    arg = sys.argv[3] if len(sys.argv) > 3 else "message"
    async with streamable_http_client(url) as (read, write):
        async with ClientSession(read, write) as session:
            await session.initialize()      # initialize + notifications/initialized
            tools = await session.list_tools()
            noms = [t.name for t in tools.tools]
            print("[client-py] tools/list =", ",".join(noms), file=sys.stderr)
            cible = outil if outil in noms else (noms[0] if noms else None)
            if cible:
                try:
                    await session.call_tool(cible, {arg: "bonjour depuis un vrai client python"})
                    print("[client-py] tools/call", cible, "ok", file=sys.stderr)
                except Exception as e:
                    print("[client-py] tools/call erreur (tolere):", e, file=sys.stderr)

asyncio.run(main())
