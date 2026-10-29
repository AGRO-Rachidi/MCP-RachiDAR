# SDK TypeScript officiel MCP v2 (revision 2026-07-28), cible de conformite.
FROM node:22.20.0-bookworm-slim
WORKDIR /app
COPY package.json ./
# Versions epinglees dans package.json ; pas de package-lock pour rester lisible.
RUN npm install --omit=dev && npm cache clean --force
COPY server.js ./
EXPOSE 6402
CMD ["node", "server.js"]
