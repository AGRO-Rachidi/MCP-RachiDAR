# Cible témoin (contrôle), version corrigée de la CVE-2025-49596
# MCP Inspector 0.14.1 : première version intégrant authMiddleware et
# originValidationMiddleware. Sert de comparaison directe avec
# targets/mcp-inspector-vuln (0.13.0) pour prouver le contraste
# attendu (401 immédiat vs traitement de la requête).

FROM node:22.20.0-bookworm-slim

WORKDIR /app

RUN npm install -g @modelcontextprotocol/inspector@0.14.1

EXPOSE 6274 6277

ENV HOST=0.0.0.0
ENV MCP_AUTO_OPEN_ENABLED=false

# CORRECTION (M4.6) : invoquer le binaire EXACT installé en global
# (mcp-inspector), et non "npx @modelcontextprotocol/inspector" qui
# retéléchargeait la DERNIÈRE version (corrigée) et faussait la preuve.
CMD ["mcp-inspector"]
