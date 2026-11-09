"""
Trafic de la démonstration M9.1 (GÉNÉRÉ PAR NOUS, dans le labo uniquement).

Trois usages ordinaires, vus ensuite par la sonde PASSIVE :
  1. le vrai client officiel (SDK Python mcp 2.3.0, mode auto) utilise le
     serveur MCP en clair (target-mcp-2026, HTTP) : liste et appel d'outil ;
  2. le même client tente le serveur PROTÉGÉ en HTTPS (target-mcp-2026-protege)
     sans jeton : refus attendu (401), que la sonde passive ne peut pas voir
     puisque tout est chiffré ;
  3. une page web banale est lue sur un service HTTP NON MCP (http.server).
Usage : python client_trafic_m91.py <fichier de sortie JSONL>
"""

import asyncio
import json
import sys
import time
import urllib.request


def noter(sortie, etape, resultat):
    with open(sortie, "a", encoding="utf-8") as f:
        f.write(json.dumps({"t": time.time(), "etape": etape,
                            "resultat": resultat}, ensure_ascii=False) + "\n")


async def principal(sortie):
    from mcp import Client

    try:
        async with Client("http://sentinel-target-mcp-2026:6400/mcp", mode="auto") as c:
            outils = await c.list_tools()
            await c.call_tool("echo", {"message": "demo M9.1"})
            noter(sortie, "mcp-2026 (HTTP)", f"ok, {len(outils.tools)} outils, "
                                             f"version {c.protocol_version}")
    except Exception as exc:
        noter(sortie, "mcp-2026 (HTTP)", f"erreur {type(exc).__name__}: {exc}"[:300])
    time.sleep(1)

    try:
        async with Client("https://sentinel-target-mcp-2026-protege:6402/mcp",
                          mode="auto") as c:
            await c.list_tools()
            noter(sortie, "protégé (HTTPS)", "INATTENDU : accès accordé sans jeton")
    except Exception as exc:
        # Refus attendu : le client n'a ni jeton ni serveur d'autorisation.
        noter(sortie, "protégé (HTTPS)", f"refusé : {type(exc).__name__}: {exc}"[:300])
    time.sleep(1)

    try:
        with urllib.request.urlopen("http://172.20.10.50:8080/", timeout=5) as r:
            noter(sortie, "service non MCP (HTTP)", f"ok, {r.status}")
    except Exception as exc:
        noter(sortie, "service non MCP (HTTP)", f"erreur {type(exc).__name__}")


if __name__ == "__main__":
    asyncio.run(principal(sys.argv[1]))
