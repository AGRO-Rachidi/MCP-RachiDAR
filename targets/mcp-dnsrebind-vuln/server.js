// Cible vulnérable — CVE-2025-66414
// SDK MCP TypeScript < 1.24.0 : StreamableHTTPServerTransport n'active pas
// enableDnsRebindingProtection par défaut. Aucune vérification de l'en-tête
// Host n'est donc appliquée sur les requêtes entrantes.
// Référence : https://github.com/advisories/GHSA-w48q-cv73-mx4w

import express from "express";
import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { StreamableHTTPServerTransport } from "@modelcontextprotocol/sdk/server/streamableHttp.js";
import { z } from "zod";

const app = express();
app.use(express.json());

const server = new McpServer({ name: "sentinel-dnsrebind-target", version: "1.0.0" });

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
  // Volontairement : aucune option de sécurité passée ici (comportement
  // par défaut de la version < 1.24.0, sans validation de l'en-tête Host).
  const transport = new StreamableHTTPServerTransport({
    sessionIdGenerator: undefined
  });
  res.on("close", () => transport.close());
  await server.connect(transport);
  await transport.handleRequest(req, res, req.body);
});

const PORT = 6300;
app.listen(PORT, "0.0.0.0", () => {
  console.log(`Cible vulnérable (rebinding DNS) à l'écoute sur le port ${PORT}`);
});
