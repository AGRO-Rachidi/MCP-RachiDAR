# Privacy / Confidentialité

*This is not legal advice; no lawyer has reviewed it. Ceci n'est pas un avis juridique.*

## In short

- **Nothing leaves your machine.** No telemetry, no account with us, no update check. The only
  outputs are those you configure yourself (for example your SIEM).
- **Nothing is sent to the network** by default. The active probe is off until you turn it on.
- **Never recorded in results:** tool arguments, responses, passwords, tokens (only whether
  authentication was *present*).

## What is recorded, and where

| Data | Where | Why |
|---|---|---|
| IP addresses of servers and of the machines calling them | `logs/` | to locate the server |
| MCP methods, tool names, Host header, times | `logs/` | to explain the finding |
| Server names seen in TLS and DNS, if you enable it | `logs/` | encrypted servers |
| User names and paths of endpoints, if you deploy osquery | Neo4j | local servers |
| Dashboard accounts (password stored as a hash) | `secrets/` | sign-in |
| Who did what in the tool (sign-ins, decisions, exports, policy changes) | `logs/securite.jsonl`, sealed | accountability |
| Raw captures you drop in the page | `logs/depots/`, a copy deleted after analysis | analysis |
| Raw captures, live mode | `run/capture/`, deleted after analysis | analysis |

An IP address usually identifies a person: treat these files as personal data. A **raw capture
contains everything that was in clear text**, including messages and passwords: keep it briefly,
share it never. Findings never prove a person did something wrong; a flagged machine is often the
victim of a malicious web page. **Do not use a finding alone for a disciplinary decision.**

## Before watching a real network

1. Get written permission from its owner.
2. Inform the people concerned, and check your local law (in Benin, the *Code du numérique* and the
   APDP; in the European Union, the GDPR).
3. Decide how long to keep data. Our suggestion: findings 90 days (the default, adjustable), raw captures
   7 days. The tool does **not** delete old results by itself: `./mcp-rachidar purger` lists what is too
   old in `logs/archives/` and asks before deleting.
4. The first time you watch a network card, the tool asks three questions about the points above and
   keeps your dated answers.

Accounts with the *lecteur* role never see the addresses of client machines, only stable pseudonyms.
Exports require a reason and are logged.

Full inventory (French): [docs/DONNEES_PERSONNELLES.md](docs/DONNEES_PERSONNELLES.md).

## En bref

Rien ne sort de votre machine. Aucun argument d'outil, aucune réponse, aucun mot de passe ni jeton
n'est enregistré dans les résultats. Les adresses IP le sont : ce sont des données personnelles.
Avant de surveiller un vrai réseau : accord écrit, information des personnes, durée de conservation.
