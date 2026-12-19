# MCP Inspector 2.15.0 (dernière version publiée au 2026-11-13, sortie le
# 2026-11-12), image FIGÉE pour la vérification ponctuelle du point 5 de la
# validation de la mission 9-bis : la route /config livre-t-elle l'environnement
# du proxy sans jeton ? (constaté sur 0.13.0, corrigé en 0.14.1). Lecture seule,
# laboratoire uniquement. Scripts d'installation des paquets NON exécutés.
# Image de base figée par son empreinte (audit du 2026-12-19) : le nom seul peut être
# republié avec un autre contenu ; l'empreinte garantit qu'une reconstruction future
# repart exactement de la même base que celle de nos mesures.
FROM node:22.20.0-bookworm-slim@sha256:b21fe589dfbe5cc39365d0544b9be3f1f33f55f3c86c87a76ff65a02f8f5848e
WORKDIR /app
RUN npm install -g --ignore-scripts @modelcontextprotocol/inspector@2.15.0 && npm cache clean --force
# HOST laissé à sa valeur par défaut (boucle locale) : la 2.15.0 refuse 0.0.0.0
# sans DANGEROUSLY_BIND_ALL_INTERFACES=true, durcissement que l on ne contourne pas.
ENV MCP_AUTO_OPEN_ENABLED=false
CMD ["mcp-inspector"]
