import { McpServer, createMcpHandler } from "@modelcontextprotocol/server";
import * as z from "zod/v4";
import fs from "node:fs";
console.log("version", JSON.parse(fs.readFileSync("node_modules/@modelcontextprotocol/server/package.json")).version);
let appels = 0;
const h = createMcpHandler(() => {
  const s = new McpServer({ name: "essai", version: "1.0.0" });
  s.registerTool("echo", { description: "d", inputSchema: z.object({ message: z.string() }) },
    async ({ message }) => { appels++; return { content: [{ type: "text", text: message }] }; });
  s.registerTool("autre", { description: "d", inputSchema: z.object({ message: z.string() }) },
    async ({ message }) => { appels++; return { content: [{ type: "text", text: "AUTRE" + message }] }; });
  return s;
});
const meta = (v = "2026-07-28") => ({ "io.modelcontextprotocol/protocolVersion": v,
  "io.modelcontextprotocol/clientInfo": { name: "c", version: "1" }, "io.modelcontextprotocol/clientCapabilities": {} });
async function t(nom, entetes, corps) {
  const r = await h.fetch(new Request("http://localhost/mcp", { method: "POST",
    headers: { "content-type": "application/json", accept: "application/json, text/event-stream", ...entetes },
    body: typeof corps === "string" ? corps : JSON.stringify(corps) }));
  console.log(nom, r.status, (await r.text()).replace(/\s+/g, " ").slice(0, 260), "| appels d'outil :", appels);
}
const V = { "mcp-protocol-version": "2026-07-28" };
const rpc = (method, params = {}) => ({ jsonrpc: "2.0", id: 1, method, params: { ...params, _meta: meta() } });
await t("T4 discover", { ...V, "mcp-method": "server/discover" }, rpc("server/discover"));
await t("T0 tools/list coherent", { ...V, "mcp-method": "tools/list" }, rpc("tools/list"));
await t("T0 tools/call coherent", { ...V, "mcp-method": "tools/call", "mcp-name": "echo" }, rpc("tools/call", { name: "echo", arguments: { message: "a" } }));
await t("T1 desync methode", { ...V, "mcp-method": "tools/list" }, rpc("tools/call", { name: "echo", arguments: { message: "a" } }));
await t("T2 desync nom", { ...V, "mcp-method": "tools/call", "mcp-name": "echo" }, rpc("tools/call", { name: "autre", arguments: { message: "a" } }));
await t("T2b desync version", { "mcp-protocol-version": "2025-11-25", "mcp-method": "tools/list" }, rpc("tools/list"));
await t("T3 sans en-tete", {}, rpc("tools/list"));
const p = '['.repeat(20000) + ']'.repeat(20000);
await t("N imbrique 2026", { ...V, "mcp-method": "tools/call", "mcp-name": "echo" },
  `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"echo","arguments":{"message":"a"},"_meta":${JSON.stringify(meta()).slice(0, -1)},"x":${p}}}}`);
await t("N imbrique herite", { "mcp-protocol-version": "2025-11-25" },
  `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"echo","arguments":{"message":"a"},"_meta":{"x":${p}}}}`);
