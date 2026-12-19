# Cible TÉMOIN (patchée), CVE-2025-66414 (rebinding DNS corrigé)
# SDK MCP TypeScript épinglé à 1.24.0 (première version qui permet
# enableDnsRebindingProtection avec liste blanche d'hôtes).

# Image de base figée par son empreinte (audit du 2026-12-19) : le nom seul peut être
# republié avec un autre contenu ; l'empreinte garantit qu'une reconstruction future
# repart exactement de la même base que celle de nos mesures.
FROM node:22.20.0-bookworm-slim@sha256:b21fe589dfbe5cc39365d0544b9be3f1f33f55f3c86c87a76ff65a02f8f5848e

WORKDIR /app

# Verrou npm recopié de l'image testée le 2026-12-19 (CVE reproduite) : npm ci installe
# exactement ces versions, vérifiées par empreinte, au lieu de résoudre « ^4.19.2 » au jour
# de la construction.
COPY package.json package-lock.json ./
RUN npm ci

COPY server.js .

EXPOSE 6301

CMD ["node", "server.js"]
