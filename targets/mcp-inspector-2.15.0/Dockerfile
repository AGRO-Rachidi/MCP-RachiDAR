# MCP Inspector 2.15.0 (dernière version publiée au 2026-11-13, sortie le
# 2026-11-12), image FIGÉE pour la vérification ponctuelle du point 5 de la
# validation de la mission 9-bis : la route /config livre-t-elle l'environnement
# du proxy sans jeton ? (constaté sur 0.13.0, corrigé en 0.14.1). Lecture seule,
# laboratoire uniquement. Scripts d'installation des paquets NON exécutés.
FROM node:22.20.0-bookworm-slim
WORKDIR /app
RUN npm install -g --ignore-scripts @modelcontextprotocol/inspector@2.15.0 && npm cache clean --force
# HOST laissé à sa valeur par défaut (boucle locale) : la 2.15.0 refuse 0.0.0.0
# sans DANGEROUSLY_BIND_ALL_INTERFACES=true, durcissement que l on ne contourne pas.
ENV MCP_AUTO_OPEN_ENABLED=false
CMD ["mcp-inspector"]
