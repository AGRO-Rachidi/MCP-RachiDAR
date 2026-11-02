// Vrai client MCP (SDK officiel TypeScript @modelcontextprotocol/sdk 1.23.0).
// But : produire sur le fil une session MCP authentique (initialize +
// notifications/initialized + tools/list + tools/call), telle qu'une vraie
// bibliothèque cliente l'émet, pour que les sondes passives soient évaluées
// sur du trafic non forgé par nous. On NE touche à rien d'offensif : on se
// contente d'une session normale vers une cible du lab.
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { StreamableHTTPClientTransport } from "@modelcontextprotocol/sdk/client/streamableHttp.js";

const url = process.argv[2];           // ex. http://sentinel-target-dnsrebind-vuln:6300/mcp
const nom = process.argv[3] || "mcp-sentinel-client-reel-ts";
const outil = process.argv[4] || "echo";
const arg  = process.argv[5] || "message";

async function main() {
  const transport = new StreamableHTTPClientTransport(new URL(url));
  const client = new Client({ name: nom, version: "1.0.0" });
  // connect() fait initialize PUIS notifications/initialized (vrai handshake).
  await client.connect(transport);
  console.error("[client-ts] connecté, serveur =", JSON.stringify(client.getServerVersion()));
  // tools/list : expose l'inventaire des outils.
  const tools = await client.listTools();
  console.error("[client-ts] tools/list =", tools.tools.map(t => t.name).join(","));
  // tools/call : appelle le premier outil disponible, s'il existe.
  const cible = tools.tools.find(t => t.name === outil) || tools.tools[0];
  if (cible) {
    const a = {}; a[arg] = "bonjour depuis un vrai client";
    try {
      const r = await client.callTool({ name: cible.name, arguments: a });
      console.error("[client-ts] tools/call", cible.name, "ok");
    } catch (e) {
      console.error("[client-ts] tools/call erreur (toléré) :", e.message);
    }
  }
  await client.close();
}
main().catch(e => { console.error("[client-ts] ÉCHEC :", e.message); process.exit(1); });
