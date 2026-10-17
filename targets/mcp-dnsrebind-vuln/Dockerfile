# Cible vulnérable, CVE-2025-66414 (rebinding DNS)
# SDK MCP TypeScript épinglé à 1.23.0 (dernière version avant le correctif 1.24.0)

FROM node:22.20.0-bookworm-slim

WORKDIR /app

COPY package.json .
RUN npm install

COPY server.js .

EXPOSE 6300

CMD ["node", "server.js"]
