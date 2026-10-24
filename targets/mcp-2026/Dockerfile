# Cible "target-mcp-2026" : serveur MCP parlant la révision 2026-07-28 du
# protocole (sans état, en-têtes Mcp-Method / Mcp-Name / MCP-Protocol-Version).
#
# Pourquoi le SDK officiel Python et cette version : mcp 2.0.0 est la première
# version stable qui implémente la révision 2026-07-28 (notes de version du
# 2026-07-28) ; 2.3.0 (2026-10-02) est la plus récente au moment du choix et
# date de plus de deux semaines. Utiliser l'implémentation officielle plutôt
# qu'un serveur écrit par nous évite de tester nos propres hypothèses : la
# validation des en-têtes est celle que livrent les mainteneurs du protocole.
#
# Cette cible est aussi le TÉMOIN CONFORME de M3.2 : elle doit rejeter une
# requête dont les en-têtes contredisent le corps (400, -32020 HeaderMismatch).
FROM python:3.12.11-slim
WORKDIR /app
RUN pip install --no-cache-dir "mcp==2.3.0"
COPY server.py .
EXPOSE 6400
CMD ["python", "server.py"]
