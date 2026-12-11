# RETIRÉ, NE PAS PUBLIER (constat FAUX) : SDK TypeScript MCP et la révision 2026-07-28

> **RECTIFICATIF (2026-12-11) : le constat « le SDK TypeScript 2.4.0 ne négocie pas 2026-07-28 »
> est FAUX.** Notre cible utilisait le transport de l'ancienne époque ; le SDK sert 2026-07-28 par
> `createMcpHandler`, déjà présent en 2.4.0. Refait avec ce point d'entrée (2.4.0 et 2.5.0) :
> `server/discover` répond, et les trois désynchronisations (méthode, nom, version) sont refusées
> par 400 et -32020 sans exécution. Les deux SDK officiels sont donc CONFORMES sur ce point.
> Preuves : docs/conformite_ts_m10/. Ce qui suit est conservé pour mémoire.


Ce fichier contient le texte d'une issue GitHub, prêt à être publié PAR AGRO
Rachidi depuis son propre compte, sur le dépôt
`modelcontextprotocol/typescript-sdk`. Il n'est PAS publié par l'outil.
Vérifications faites le 2026-10-31 (et déjà le 2026-10-29) sur `@modelcontextprotocol/server` 2.4.0.

Rappel de divulgation responsable : ceci n'est pas une faille de sécurité, mais
un écart entre la documentation et le comportement négocié. Le ton est factuel
et courtois.

---

## Titre proposé

Stable v2 (`@modelcontextprotocol/server` 2.4.0) does not negotiate protocol version `2026-07-28`, although the README states it implements that revision

## Corps (anglais)

**Summary**

The README of the v2 line states that the SDK implements the `2026-07-28` MCP
specification, but the published stable package `@modelcontextprotocol/server@2.4.0`
does not appear to negotiate that protocol version: its exported constants top
out at `2025-11-25`, and a request announcing `MCP-Protocol-Version: 2026-07-28`
is rejected as unsupported. I would like to understand whether this is expected
(and the README should be read differently) or whether `2026-07-28` is meant to
be negotiable in this release.

**Environment**

- Package: `@modelcontextprotocol/server@2.4.0` (installed fresh from npm)
- Node.js 22.20.0

**What the README says**

> This is v2 of the MCP TypeScript SDK, the stable release line, implementing the
> [2026-07-28 MCP spec](https://modelcontextprotocol.io/specification/2026-07-28).

**What the package exports at runtime**

```
LATEST_PROTOCOL_VERSION          = 2025-11-25
SUPPORTED_PROTOCOL_VERSIONS      = ["2025-11-25","2025-06-18","2025-03-26","2024-11-05","2024-10-07"]
DEFAULT_NEGOTIATED_PROTOCOL_VERSION = 2025-03-26
```

`2026-07-28` is not in `SUPPORTED_PROTOCOL_VERSIONS`. (The string `2026-07-28`
does appear inside the compiled `dist/`, so the revision's code paths seem
present but not enabled by default.)

**Steps to reproduce**

1. `npm install @modelcontextprotocol/server@2.4.0`
2. Stand up a minimal server over Streamable HTTP (Node adapter), register a
   trivial tool.
3. Send a POST whose `MCP-Protocol-Version` header and body `_meta`
   `io.modelcontextprotocol/protocolVersion` are both `2026-07-28`.

**Observed**

```
HTTP 400
{"jsonrpc":"2.0","error":{"code":-32000,
 "message":"Bad Request: Unsupported protocol version: 2026-07-28 (supported versions: 2025-11-25, 2025-06-18, 2025-03-26, 2024-11-05, 2024-10-07)"}}
```

Passing `supportedProtocolVersions: ["2026-07-28", ...]` to the transport (the
documented option) did not change this: the request is still rejected, which is
consistent with a guard that refuses to enable a version the SDK does not treat
as supported.

**Question / request**

- Is `2026-07-28` intended to be negotiable in the published `2.4.0`? If so, how
  should a server opt in?
- If `2025-11-25` is the highest negotiated version in this release, could the
  README wording be clarified (for example, "targeting" or "implementing, with
  `2026-07-28` available in a future/opt-in release") to avoid confusion?

Thank you for the SDK and for any clarification. Happy to provide a minimal
reproduction repository if helpful.

---

## Pourquoi ce signalement (pour AGRO)

MCP-RachiDAR s'appuie sur la révision 2026-07-28 (validation en-tête/corps,
server/discover). Savoir que le SDK TypeScript officiel stable négocie encore
2025-11-25 par défaut change ce qu'un déploiement rencontrera réellement sur le
réseau (surtout des serveurs 2025-11-25 côté TypeScript). C'est consigné dans
docs/CONFORMITE.md et docs/REFERENCES.md.
