# MCP-RachiDAR

[![DOI](https://zenodo.org/badge/DOI/10.5281/zenodo.25451804.svg)](https://doi.org/10.5281/zenodo.25451804)

**Find the MCP servers running on your network, and know which ones are dangerous.**
A passive, open-source detector for security teams with limited resources. Like a passive radar, by default
it locates hidden targets by listening, without emitting anything.
Version française : [README.fr.md](README.fr.md) · [Guide utilisateur](docs/GUIDE_UTILISATEUR.md)

MCP (Model Context Protocol) lets AI agents use your company's tools and data. Anyone can start an
MCP server on a laptop in one command, often with no password. MCP-RachiDAR watches network traffic
and tells you:

- which MCP servers exist, including those nobody declared;
- which ones answer without authentication, accept forged host names, or run a known vulnerable version;
- which tools were listed or called, and by which machines;
- what to do about each finding, in plain language.

It only listens. It sends nothing to the network by default, and nothing leaves your machine.

## Quick start

Linux, Python 3.10 or later (tested on 3.12), about 60 MB of disk. No Docker needed.

```bash
git clone https://github.com/AGRO-Rachidi/MCP-RachiDAR.git && cd MCP-RachiDAR
./mcp-rachidar installer      # one-time setup
./mcp-rachidar lancer         # open the dashboard (or double-click the icon)
```

Then everything is a click: see a demo, drop a capture file, say what is allowed, invite colleagues.
The same actions exist on the command line:

| You want to | Command |
|---|---|
| See it work on a sample capture | `./mcp-rachidar demo` |
| Analyze a capture file | `./mcp-rachidar analyser capture.pcap` |
| Watch a network card live | “Surveiller en direct” button, or `./mcp-rachidar surveiller eth0` |
| Say what is allowed on your network | `./mcp-rachidar politique creer` |
| Check your policy for mistakes | `./mcp-rachidar politique verifier` |
| Send findings to a SIEM (Wazuh) | `./mcp-rachidar siem` ([docs/WAZUH.md](docs/WAZUH.md)) |
| Fix a problem | `./mcp-rachidar docteur` |
| Update / remove | `./mcp-rachidar mettre-a-jour` / `desinstaller` |

Command names and messages are in French; an English interface is planned.

**Before watching a real network**, get written permission from its owner and read
[PRIVACY.md](PRIVACY.md).

## What it cannot see

- The content of encrypted traffic (TLS). It still sees server names; place it behind your reverse
  proxy to see more ([docs/DEPLOIEMENT_PROXY.md](docs/DEPLOIEMENT_PROXY.md)).
- Servers that talk only inside one machine (stdio). The optional endpoint inventory covers them
  ([docs/INVENTAIRE_POSTE.md](docs/INVENTAIRE_POSTE.md)).
- Traffic that does not pass in front of the sensor ([docs/MODELE_DE_MENACE.md](docs/MODELE_DE_MENACE.md)).

This is research software, evaluated on laboratory traffic and on third-party captures that predate
MCP. It has not been evaluated on enterprise MCP traffic. Results and limits:
[docs/EVALUATION.md](docs/EVALUATION.md) (in French).

## For researchers

Labeled corpus (CC BY 4.0): [datasets/mcp-rachidar-corpus-v1](datasets/mcp-rachidar-corpus-v1/DATASHEET.md).
Reproduction: [docs/REPRODUCTIBILITE.md](docs/REPRODUCTIBILITE.md). Citation: [CITATION.cff](CITATION.cff);
archived version v0.12-article, cited by the article: [doi:10.5281/zenodo.25451805](https://doi.org/10.5281/zenodo.25451805).
Article (preprint): [doi:10.5281/zenodo.25453887](https://doi.org/10.5281/zenodo.25453887).

The laboratory reproduces three published vulnerabilities (CVE-2025-49596 in MCP Inspector,
CVE-2025-66414 in the TypeScript SDK, CVE-2026-49257 in mcp-pinot). One command checks all three,
each against its fixed version when one exists, and stops the targets afterwards:
`bash scripts/reproduire_cve.sh` (Docker required; details in [docs/REFERENCES.md](docs/REFERENCES.md)).

The vulnerable targets of the laboratory never start by themselves: they require
`docker compose --profile labo`. Never expose them to a network.

## Contributing, security, license

The former default Neo4j password and the `sk-test-` token that appear in this repository and its
history are inactive test values.

[CONTRIBUTING.md](CONTRIBUTING.md) · [SECURITY.md](SECURITY.md) · [PRIVACY.md](PRIVACY.md) ·
[CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md) · [Apache 2.0](LICENSE)

Author: AGRO Tchêgoun Rachidi ([ORCID 0009-0000-4594-1734](https://orcid.org/0009-0000-4594-1734)), independent researcher, Benin. Contact: through GitHub.
