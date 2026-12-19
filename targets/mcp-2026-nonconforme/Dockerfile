# Cible "target-mcp-2026-nonconforme" : serveur MCP MINIMAL écrit par nous,
# volontairement NON CONFORME à la révision 2026-07-28 sur un seul point :
# il ne compare pas les en-têtes Mcp-Method / Mcp-Name au corps JSON-RPC.
#
# Pourquoi l'écrire nous-mêmes : aucune implémentation officielle n'est
# (heureusement) livrée avec ce défaut. C'est une "cible de non-conformité
# minimale", documentée comme telle dans docs/DESYNC.md : elle ne prétend pas
# représenter un produit réel, seulement le comportement interdit par la
# spécification, pour que la sonde puisse être éprouvée dessus.
#
# Bibliothèque standard uniquement : aucune dépendance à épingler.
# Image de base figée par son empreinte (audit du 2026-12-19) : le nom seul peut être
# republié avec un autre contenu ; l'empreinte garantit qu'une reconstruction future
# repart exactement de la même base que celle de nos mesures.
FROM python:3.12.11-slim@sha256:47ae396f09c1303b8653019811a8498470603d7ffefc29cb07c88f1f8cb3d19f
WORKDIR /app
COPY server.py .
EXPOSE 6401
CMD ["python", "server.py"]
