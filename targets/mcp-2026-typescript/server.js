// Cible de conformite M5.5 : serveur MCP minimal bati sur le SDK TypeScript
// OFFICIEL v2 (@modelcontextprotocol/server 2.4.0), qui implemente la revision
// 2026-07-28. But : soumettre une implementation TIERCE de reference au banc de
// conformite (scripts/tester_conformite.sh) et observer si elle rejette bien la
// desynchronisation en-tete/corps (HeaderMismatch, -32020). On n'ajoute AUCUNE
// validation maison : on expose le comportement natif du SDK.
import express from "express";
import * as z from "zod/v4";
import { McpServer } from "@modelcontextprotocol/server";
import { NodeStreamableHTTPServerTransport } from "@modelcontextprotocol/node";

const PORT = Number(process.env.PORT || 6402);
const app = express();
app.use(express.json());

// Transport sans etat (revision 2026-07-28 : pas de session au niveau du
// protocole). Un serveur et un transport par requete, comme l'exemple officiel.
app.post("/mcp", async (req, res) => {
  const server = new McpServer({ name: "sentinel-ts-2026", version: "1.0.0" });
  server.registerTool(
    "echo",
    { description: "Renvoie le message recu.", inputSchema: z.object({ message: z.string() }) },
    async ({ message }) => ({ content: [{ type: "text", text: message }] })
  );
  // CONSTAT M5.5 : le SDK TS officiel stable 2.4.0 a LATEST_PROTOCOL_VERSION =
  // 2025-11-25 ; sa liste SUPPORTED ne contient PAS 2026-07-28, et la garde
  // "version future inconnue" refuse de l'activer meme via supportedProtocolVersions.
  // Ce serveur negocie donc 2025-11-25 (epoque a session), pas 2026-07-28.
  const transport = new NodeStreamableHTTPServerTransport({ sessionIdGenerator: undefined });
  await server.connect(transport);
  await transport.handleRequest(req, res, req.body);
});

app.listen(PORT, "0.0.0.0", () => console.log(`sentinel-ts-2026 ecoute sur ${PORT}`));
