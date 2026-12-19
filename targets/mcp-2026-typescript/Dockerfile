# SDK TypeScript officiel MCP v2 (revision 2026-07-28), cible de conformite.
# Image de base figée par son empreinte (audit du 2026-12-19) : le nom seul peut être
# republié avec un autre contenu ; l'empreinte garantit qu'une reconstruction future
# repart exactement de la même base que celle de nos mesures.
FROM node:22.20.0-bookworm-slim@sha256:b21fe589dfbe5cc39365d0544b9be3f1f33f55f3c86c87a76ff65a02f8f5848e
WORKDIR /app
# Verrou npm recopié de l'image construite le 2026-10-29 et utilisée pour nos mesures de
# conformité : npm ci installe exactement ces versions, vérifiées par empreinte, y compris
# celles des dépendances indirectes, que package.json ne fige pas.
COPY package.json package-lock.json ./
RUN npm ci --omit=dev && npm cache clean --force
COPY server.js ./
EXPOSE 6402
CMD ["node", "server.js"]
