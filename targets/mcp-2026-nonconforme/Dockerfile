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
FROM python:3.12.11-slim
WORKDIR /app
COPY server.py .
EXPOSE 6401
CMD ["python", "server.py"]
