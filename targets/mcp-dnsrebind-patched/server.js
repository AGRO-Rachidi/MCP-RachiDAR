// Cible TÉMOIN (patchée) — CVE-2025-66414
// SDK MCP TypeScript >= 1.24.0 AVEC enableDnsRebindingProtection activé et
// liste blanche d'hôtes. Groupe de contrôle du labo : sur un test IDENTIQUE
// à celui de la cible vulnérable (requête avec Host falsifié), ce serveur
// DOIT rejeter la requête (HTTP 403) au lieu de l'accepter (200).
// Référence : https://github.com/advisories/GHSA-w48q-cv73-mx4w
//
// C'est la réponse à l'item « À faire » du journal : test de contrôle avec
// le SDK >= 1.24.0 et enableDnsRebindingProtection activé, pour observer le
// rejet attendu (403) et clore la preuve par groupe témoin, comme pour
// CVE-2025-49596 (Inspector 0.13.0 vs 0.14.1).

import express from "express";
import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { StreamableHTTPServerTransport } from "@modelcontextprotocol/sdk/server/streamableHttp.js";
import { z } from "zod";

const PORT = 6301;

const app = express();
app.use(express.json());

const server = new McpServer({ name: "sentinel-dnsrebind-patched", version: "1.0.0" });

server.registerTool(
  "echo",
  {
    title: "Echo",
    description: "Renvoie le message reçu",
    inputSchema: { message: z.string() }
  },
  async ({ message }) => ({
    content: [{ type: "text", text: message }]
  })
);

app.post("/mcp", async (req, res) => {
  // DIFFÉRENCE UNIQUE avec la cible vulnérable : la protection contre le
  // rebinding DNS est explicitement activée et une liste blanche d'hôtes
  // légitimes est fournie. Toute requête dont l'en-tête Host n'y figure pas
  // est rejetée AVANT traitement applicatif.
  const transport = new StreamableHTTPServerTransport({
    sessionIdGenerator: undefined,
    enableDnsRebindingProtection: true,
    allowedHosts: [
      "127.0.0.1",
      `127.0.0.1:${PORT}`,
      "localhost",
      `localhost:${PORT}`
    ]
  });
  res.on("close", () => transport.close());
  await server.connect(transport);
  await transport.handleRequest(req, res, req.body);
});

app.listen(PORT, "0.0.0.0", () => {
  console.log(`Cible témoin (rebinding DNS corrigé) à l'écoute sur le port ${PORT}`);
});
