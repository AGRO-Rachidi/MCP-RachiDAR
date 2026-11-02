# Vrai client MCP MODERNE (SDK officiel Python "mcp", API haut niveau
# mcp.Client avec mode="auto"). Contrairement a ClientSession (handshake,
# plafonne a LATEST_HANDSHAKE_VERSION = 2025-11-25), mcp.Client en mode "auto"
# sonde d'abord server/discover : contre un serveur 2026-07-28, il adopte la
# revision MODERNE 2026-07-28. But : produire du VRAI trafic 2026-07-28 (et non
# forge) vers target-mcp-2026, pour evaluer les sondes dessus. Aucun code
# offensif : session normale vers une cible du lab.
import sys, asyncio
from mcp import Client

async def main():
    url = sys.argv[1]
    outil = sys.argv[2] if len(sys.argv) > 2 else "echo"
    arg = sys.argv[3] if len(sys.argv) > 3 else "message"
    async with Client(url, mode="auto") as client:
        print("[client-moderne] version negociee =", client.protocol_version,
              file=sys.stderr)
        tools = await client.list_tools()
        noms = [t.name for t in tools.tools]
        print("[client-moderne] tools/list =", ",".join(noms), file=sys.stderr)
        cible = outil if outil in noms else (noms[0] if noms else None)
        if cible:
            try:
                await client.call_tool(cible, {arg: "bonjour depuis un vrai client moderne"})
                print("[client-moderne] tools/call", cible, "ok", file=sys.stderr)
            except Exception as e:
                print("[client-moderne] tools/call erreur (tolere):", e, file=sys.stderr)

asyncio.run(main())
