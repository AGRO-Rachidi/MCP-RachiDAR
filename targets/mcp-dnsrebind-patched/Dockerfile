# Cible TÉMOIN (patchée), CVE-2025-66414 (rebinding DNS corrigé)
# SDK MCP TypeScript épinglé à 1.24.0 (première version qui permet
# enableDnsRebindingProtection avec liste blanche d'hôtes).

FROM node:22.20.0-bookworm-slim

WORKDIR /app

COPY package.json .
RUN npm install

COPY server.js .

EXPOSE 6301

CMD ["node", "server.js"]
