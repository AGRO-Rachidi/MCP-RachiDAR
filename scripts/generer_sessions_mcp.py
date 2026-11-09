"""
Sessions MCP chiffrées pour le classifieur de M9.4 (GÉNÉRÉES PAR NOUS).

Chaque session ouvre UN vrai client officiel (SDK Python mcp 2.3.0, mode auto)
vers le serveur derrière le proxy TLS du banc, puis suit un profil tiré au
hasard (graine fixée : jeux d'apprentissage et de test produits séparément) :
  court       : découverte, liste des outils, au plus un appel ;
  interactif  : liste puis 2 à 15 appels, pauses de réflexion exponentielles ;
  long        : appels étalés sur 20 à 40 secondes (agent qui travaille).
Les arguments ont une taille aléatoire, pour ne pas figer la taille des flux.
Outil appelé : echo (défaut, réponse = requête) ou lire_capteur (réponse courte,
indépendante de la requête) ; le second sert à tester si le classifieur a
appris la SYMÉTRIE de l'écho plutôt que MCP (M9.4).
Usage : python generer_sessions_mcp.py <url> <graine> <nb_sessions> <sortie.jsonl> [outil]
"""

import asyncio
import json
import random
import sys
import time


async def session(url, profil, rng, outil="echo"):
    from mcp import Client
    appels = {"court": rng.randint(0, 1), "interactif": rng.randint(2, 15),
              "long": rng.randint(5, 12)}[profil]
    pause = {"court": 0.2, "interactif": 0.5, "long": 3.0}[profil]
    async with Client(url, mode="auto") as c:
        await c.list_tools()
        for _ in range(appels):
            await asyncio.sleep(rng.expovariate(1 / pause))
            message = "x" * rng.randint(1, 2000)
            if outil == "echo":
                await c.call_tool("echo", {"message": message})
            else:
                await c.call_tool("lire_capteur", {"identifiant": message[:rng.randint(1, 40)]})
    return appels


def main():
    url, graine, n, sortie = sys.argv[1], int(sys.argv[2]), int(sys.argv[3]), sys.argv[4]
    outil = sys.argv[5] if len(sys.argv) > 5 else "echo"
    rng = random.Random(graine)
    with open(sortie, "a", encoding="utf-8") as f:
        for i in range(n):
            profil = rng.choices(["court", "interactif", "long"], weights=[4, 4, 2])[0]
            debut = time.time()
            try:
                appels = asyncio.run(session(url, profil, rng, outil))
                res = "ok"
            except Exception as exc:
                appels, res = None, f"erreur {type(exc).__name__}"
            f.write(json.dumps({"graine": graine, "session": i, "profil": profil, "outil": outil,
                                "appels": appels, "debut": debut, "fin": time.time(),
                                "resultat": res}) + "\n")
            f.flush()
            time.sleep(rng.uniform(0.2, 1.0))


if __name__ == "__main__":
    main()
