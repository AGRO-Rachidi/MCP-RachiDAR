# Cible vulnérable, CVE-2025-49596
# MCP Inspector < 0.14.1 : absence d'authentification entre le proxy et le
# client UI, permettant une exécution de code à distance (RCE).
# Référence : https://github.com/advisories/GHSA-7f8r-222p-6f5g
#
# NE JAMAIS exposer ce conteneur au-delà de 127.0.0.1 ou d'un réseau isolé.

FROM node:22.20.0-bookworm-slim

WORKDIR /app

# Version épinglée volontairement à la dernière release vulnérable
RUN npm install -g @modelcontextprotocol/inspector@0.13.0

EXPOSE 6274 6277

# HOST=0.0.0.0 est nécessaire À L'INTÉRIEUR du conteneur pour que le port
# forwarding Docker fonctionne. La restriction réelle se fait au niveau du
# mapping de port dans docker-compose.yml (127.0.0.1:xxxx), pas ici.
ENV HOST=0.0.0.0
ENV MCP_AUTO_OPEN_ENABLED=false

# CORRECTION (M4.6) : invoquer le binaire EXACT installé en global
# (mcp-inspector), et non "npx @modelcontextprotocol/inspector" qui
# retéléchargeait la DERNIÈRE version (corrigée) et faussait la preuve.
CMD ["mcp-inspector"]
