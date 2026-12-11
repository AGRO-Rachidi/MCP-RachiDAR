// =============================================================================
// MCP-RachiDAR, 9B.4 : dans quel ORDRE les SDK TypeScript officiels placent-ils
// leurs barrières (Host, lecture du JSON, jeton Bearer) ?
//
// Pourquoi : depuis M9.7, nos constats lisent un 400/422 comme « refus du
// CONTENU, donc APRÈS les barrières d'authentification et de Host » (vérifié
// seulement pour le SDK Python). Si un SDK lit le JSON AVANT de vérifier le
// jeton, un corps mal formé envoyé sans jeton à un serveur PROTÉGÉ reçoit 400,
// et nous conclurions à tort « accès sans authentification ».
//
// Montage « comme la documentation » des deux générations :
//   v1 : @modelcontextprotocol/sdk 1.32.2 (createMcpExpressApp, requireBearerAuth)
//   v2 : @modelcontextprotocol/server 2.4.0 + express 2.0.2 + node 2.1.2
// createMcpExpressApp(allowedHosts) puis requireBearerAuth SUR LA ROUTE /mcp.
// Aucun réglage maison des barrières : on observe le comportement natif.
// Jeton accepté (labo seulement) : variable JETON_LABO ; aucun secret réel.
// =============================================================================
import * as z from "zod/v4";

const GEN = process.env.GENERATION || "v2";          // "v1" ou "v2"
const PORT = Number(process.env.PORT || (GEN === "v1" ? 6411 : 6412));
const NOM = process.env.NOM || "sentinel-ts-barrieres";
const JETON = process.env.JETON_LABO || "jeton-labo-invalide-par-defaut";
const HOTES = [NOM, "localhost", "127.0.0.1"];

// Vérificateur de jeton : même interface dans les deux générations
// (verifyAccessToken -> informations d'accès, avec une expiration obligatoire).
const verifier = {
  async verifyAccessToken(token) {
    if (token !== JETON) {
      const { InvalidTokenError } = GEN === "v1"
        ? await import("@modelcontextprotocol/sdk/server/auth/errors.js")
        : { InvalidTokenError: null };
      if (InvalidTokenError) throw new InvalidTokenError("jeton inconnu");
      const { OAuthError, OAuthErrorCode } = await import("@modelcontextprotocol/server");
      throw new OAuthError(OAuthErrorCode.InvalidToken, "jeton inconnu");
    }
    return { token, clientId: "client-labo", scopes: [], expiresAt: Math.floor(Date.now() / 1000) + 300 };
  },
};

let app, McpServer, Transport, requireBearerAuth;
if (GEN === "v1") {
  ({ createMcpExpressApp: app } = await import("@modelcontextprotocol/sdk/server/express.js"));
  ({ requireBearerAuth } = await import("@modelcontextprotocol/sdk/server/auth/middleware/bearerAuth.js"));
  ({ McpServer } = await import("@modelcontextprotocol/sdk/server/mcp.js"));
  ({ StreamableHTTPServerTransport: Transport } = await import("@modelcontextprotocol/sdk/server/streamableHttp.js"));
} else {
  ({ createMcpExpressApp: app, requireBearerAuth } = await import("@modelcontextprotocol/express"));
  ({ McpServer } = await import("@modelcontextprotocol/server"));
  ({ NodeStreamableHTTPServerTransport: Transport } = await import("@modelcontextprotocol/node"));
}

const application = app({ host: "0.0.0.0", allowedHosts: HOTES });
// Transport sans état, un serveur par requête (exemples officiels sans session).
// AUTH=0 : variante SANS jeton exigé (serveur ouvert, mais Host toujours contrôlé
// par createMcpExpressApp) : sert à voir comment nous lisons son refus de Host.
const barriereJeton = process.env.AUTH === "0" ? [] : [requireBearerAuth({ verifier })];
application.post("/mcp", ...barriereJeton, async (req, res) => {
  // 9B.1 (labo seulement) : identité ANNONCÉE choisie par variables d'environnement,
  // pour vérifier la détection d'une version vulnérable connue. L'identité MCP est
  // déclarative : n'importe quel serveur peut annoncer n'importe quel nom.
  const serveur = new McpServer({ name: process.env.NOM_ANNONCE || `sentinel-ts-barrieres-${GEN}`,
                                  version: process.env.VERSION_ANNONCEE || "1.0.0" });
  serveur.registerTool("echo", { description: "Renvoie le message reçu.",
    inputSchema: GEN === "v1" ? { message: z.string() } : z.object({ message: z.string() }) },
    async ({ message }) => ({ content: [{ type: "text", text: message }] }));
  const transport = new Transport({ sessionIdGenerator: undefined });
  await serveur.connect(transport);
  await transport.handleRequest(req, res, req.body);
});
application.listen(PORT, "0.0.0.0", () => console.log(`ts-barrieres ${GEN} écoute sur ${PORT}`));
