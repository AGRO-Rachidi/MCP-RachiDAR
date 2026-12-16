# Titre et résumé de l'article (BROUILLON, 2026-12-01)

Statut : premier jet, à relire par AGRO et par le superviseur ; sert d'abord à la
demande de parrainage arXiv (cs.CR). Chaque chiffre renvoie à une mesure publiée
du dépôt (colonne « source » en bas). Rien n'est affirmé « en premier » : seulement
« à notre connaissance ».

## Titre

Passive Network Detection and Governance of Shadow and Vulnerable MCP Servers for
Resource-Constrained SOCs

## Résumé (anglais, environ 240 mots) : À RÉÉCRIRE EN DERNIER selon docs/GUIDE_STYLE_ARTICLE.md (revendication resserrée le 2026-12-10)

AI agents increasingly reach internal tools and data through the Model Context
Protocol (MCP). Security operations centres (SOCs) rarely control these agents or
their servers, but they do see the network. Recent work detects unsanctioned
agents on endpoints or classifies MCP traffic in commercial gateways that relay
user traffic; open-source signatures match the session-based epoch in clear HTTP; to our knowledge, no open-source sensor recognizes both protocol epochs, including the stateless 2026-07-28 revision, and checks traffic against an organization's policy. We present MCP-RachiDAR, an
open-source passive sensor (PCAP analyser and Zeek package) with a declarative
governance policy. Beyond discovering servers, it flags behaviours: requests
accepted without authentication, DNS rebinding including over HTTPS via SNI,
header/body desynchronisation introduced by the 2026-07-28 protocol revision,
obsolete protocol versions, known-vulnerable server versions and undeclared
outbound connectivity. Findings are consolidated per server and exported as Sigma
and Wazuh rules. An optional read-only active probe and an endpoint inventory
(osquery) are fused with the network view, each source with measured blind spots.
We release a labelled corpus built with official SDK clients, and report every
result before and after correction. On two real third-party captures recorded
before MCP existed, the sensors raise no false positive: the defects revealed by
the first capture were fixed, and the second, held out, confirmed the fixes
without further change. The Zeek package adds no measurable throughput cost. An evasion bench shows complementary blind
spots between the two network sensors. Finally, we harden the tool itself: a
self-penetration test, fuzzing of every parser (which found twelve crashes, three
triggerable by any host on the network) and a pinned, hash-verified supply chain.

## Sources des affirmations du résumé

| Affirmation | Source dans le dépôt |
|---|---|
| détection sur poste et passerelles commerciales | docs/VEILLE_2026-12.md (arXiv:2611.12377, ADR 2605.17380, Cloudflare) |
| « à notre connaissance, aucun outil ouvert » | docs/VEILLE_2026-12.md, docs/ETAT_DE_L_ART.md (veille non exhaustive) |
| comportements détectés | README.md, docs/DESYNC.md, docs/EVALUATION.md (9B.1, 9B.6), docs/CONNECTIVITE_SORTANTE.md |
| constats, Sigma et Wazuh | docs/SEVERITE.md, rules/sigma/ (18 règles), docs/EVALUATION.md (9B.3) |
| sonde active, osquery, fusion | docs/SONDE_ACTIVE.md, docs/INVENTAIRE_POSTE.md, docs/FUSION.md, docs/COUVERTURE.md |
| corpus, clients officiels | datasets/mcp-rachidar-corpus-v1/, docs/EVALUATION.md (M7.1) |
| 0 faux positif : défauts révélés par CTU-Normal-32 corrigés (M5.3 chemin /mcp côté Zeek ; M9.2 règle du registre), CTU-Normal-23 à 0 du premier coup | docs/EVALUATION.md (M5.3, M6.2, décisions du point d'étape de la mission 9) |
| surcoût du paquet Zeek non mesurable | docs/PERFORMANCES.md (M6.1, M8.1) |
| banc d'évasion | docs/BANC_EVASION.md (M7.4) |
| auto-pentest, fuzzing, chaîne | docs/EVALUATION.md (M10.2, M10.4), docs/FUZZING.md, docs/CHAINE_APPROVISIONNEMENT.md |

Vérifié le 2026-12-01 : faux positifs sur CTU-Normal-23 (0 et 0, du premier coup).
À revérifier avant dépôt : formulation de M8.1 (« surcoût non mesurable ») ; nombre de règles
Sigma au dépôt ; ajout éventuel des quatre compléments de la veille.
