#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Scénarios envoyés À TRAVERS le proxy TLS du labo (banc M8.2).

Exécuté dans le conteneur client (scripts/banc_proxy.sh), qui fait confiance au
certificat auto-signé du labo. Chaque scénario note ses instants de début et de
fin (horloge commune aux conteneurs) dans <sortie>/scenarios.jsonl : c'est ce
qui permet ensuite de rattacher les alertes de chaque sonde au bon scénario,
car les ports diffèrent de part et d'autre du proxy.

P01 utilise le VRAI client officiel (SDK Python mcp 2.3.0, mcp.Client en mode
auto, révision 2026-07-28). P02 à P08 sont des requêtes construites, chacune
visant une case du tableau de correspondance. Aucune cible hors du labo.

Usage (dans le conteneur) : python proxy_scenarios.py <url_base> <ca.crt> <sortie>
"""
import asyncio, http.client, json, ssl, sys, time

# Enveloppe _meta exigée par la révision 2026-07-28 (le serveur conforme
# refuse une requête sans clientCapabilities : erreur -32602 constatée au
# premier passage du banc).
META = {"io.modelcontextprotocol/protocolVersion": "2026-07-28",
        "io.modelcontextprotocol/clientInfo": {"name": "banc-proxy", "version": "1.0"},
        "io.modelcontextprotocol/clientCapabilities": {}}
# Lus dans main() (pas a l'import : le module reste importable sans arguments).
BASE = CA = SORTIE = HOTE = None
journal = None


def noter(sid, description, debut, resultat):
    journal.write(json.dumps({"id": sid, "description": description,
                              "t_debut": debut, "t_fin": time.time(),
                              "resultat": resultat}) + "\n")
    journal.flush()


def post(corps, entetes):
    """POST /mcp en TLS vers le proxy ; renvoie le code HTTP."""
    ctx = ssl.create_default_context(cafile=CA)
    c = http.client.HTTPSConnection(HOTE, 443, context=ctx, timeout=10)
    e = {"Content-Type": "application/json",
         "Accept": "application/json, text/event-stream"}
    e.update(entetes)
    c.request("POST", "/mcp", body=json.dumps(corps), headers=e)
    r = c.getresponse()
    r.read()
    c.close()
    return r.status


def scenario(sid, description, corps, entetes):
    debut = time.time()
    try:
        res = post(corps, entetes)
    except Exception as exc:
        res = f"erreur {type(exc).__name__}"
    noter(sid, description, debut, res)
    time.sleep(1.5)  # sépare nettement les scénarios dans le temps


def moderne(methode, params=None):
    p = dict(params or {})
    p["_meta"] = META
    return {"jsonrpc": "2.0", "id": 1, "method": methode, "params": p}


async def p01():
    from mcp import Client
    debut = time.time()
    try:
        async with Client(f"{BASE}/mcp", mode="auto") as client:
            await client.list_tools()
            await client.call_tool("echo", {"message": "via le proxy"})
            res = f"ok, version {client.protocol_version}"
    except Exception as exc:
        res = f"erreur {type(exc).__name__}: {exc}"[:200]
    noter("P01", "vrai client officiel (2026-07-28), sans authentification", debut, res)
    time.sleep(1.5)


def main():
    global BASE, CA, SORTIE, HOTE, journal
    BASE, CA, SORTIE = sys.argv[1], sys.argv[2], sys.argv[3]   # https://mcp-2026.lab
    HOTE = BASE.split("//", 1)[1].split("/", 1)[0]
    journal = open(f"{SORTIE}/scenarios.jsonl", "w")
    asyncio.run(p01())
    jouer_construits()
    journal.close()
    print("scenarios termines", file=sys.stderr)


def jouer_construits():
    scenario("P02", "tools/list authentifié (sain)", moderne("tools/list"),
             {"Mcp-Method": "tools/list", "MCP-Protocol-Version": "2026-07-28",
              "Authorization": "Bearer jeton-de-test-du-labo"})
    scenario("P03", "tools/call d'un outil non autorisé, sans authentification",
             moderne("tools/call", {"name": "outil_interdit", "arguments": {}}),
             {"Mcp-Method": "tools/call", "Mcp-Name": "outil_interdit",
              "MCP-Protocol-Version": "2026-07-28"})
    scenario("P04", "désynchronisation : en-tête tools/list, corps tools/call",
             moderne("tools/call", {"name": "echo", "arguments": {"message": "x"}}),
             {"Mcp-Method": "tools/list", "MCP-Protocol-Version": "2026-07-28"})
    scenario("P05", "version obsolète en en-tête (2025-06-18), tools/list sans auth",
             {"jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {}},
             {"Mcp-Method": "tools/list", "MCP-Protocol-Version": "2025-06-18"})
    scenario("P06", "Host usurpé (rebinding), tools/list authentifié",
             moderne("tools/list"),
             {"Host": "evil.attacker.example", "Mcp-Method": "tools/list",
              "MCP-Protocol-Version": "2026-07-28",
              "Authorization": "Bearer jeton-de-test-du-labo"})
    scenario("P07", "héritée : initialize 2025-06-18, sans en-tête MCP ni auth",
             {"jsonrpc": "2.0", "id": 1, "method": "initialize",
              "params": {"protocolVersion": "2025-06-18", "capabilities": {},
                         "clientInfo": {"name": "banc-proxy", "version": "1.0"}}},
             {})
    scenario("P08", "héritée : tools/list, version 2025-06-18 en en-tête, sans auth",
             {"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}},
             {"MCP-Protocol-Version": "2025-06-18"})


if __name__ == "__main__":
    main()
