# Références des vulnérabilités, MCP-SENTINEL

Ce fichier est la source unique des vulnérabilités reproduites dans le labo.
Tout autre fichier (README, règles Sigma, Dockerfiles, dashboard) renvoie ici
plutôt que de recopier les identifiants, pour éviter les divergences.

Principe d'honnêteté : les identifiants et métriques CVSS ci-dessous sont
repris des sources citées. Les éléments que nous n'avons pas pu vérifier
publiquement sont marqués NON VÉRIFIÉ.

## CVE-2025-49596 : absence d'authentification (MCP Inspector)

- Composant : MCP Inspector (outil de débogage), versions antérieures à 0.14.1.
- Nature : le proxy accepte des requêtes sans vérification d'identité, ce qui
  peut mener à une exécution de code à distance côté poste de développement.
- Correctif : 0.14.1 (ajout d'un middleware d'authentification et de
  validation d'origine).
- CVSS : 9.4 (repris des sources ci-dessous).
- Références :
  - https://nvd.nist.gov/vuln/detail/CVE-2025-49596
  - https://github.com/advisories/GHSA-7f8r-222p-6f5g
- Reproduction labo : `targets/mcp-inspector-vuln` (0.13.0) contre le témoin
  `targets/mcp-inspector-patched` (0.14.1). Contraste attendu : 200/500 côté
  vulnérable, 401 côté corrigé.

## CVE-2025-66414 : rebinding DNS (SDK MCP TypeScript)

- Composant : SDK MCP TypeScript, versions antérieures à 1.24.0.
- Nature : `StreamableHTTPServerTransport` ne valide pas l'en-tête Host par
  défaut ; une page malveillante peut faire contacter un serveur MCP local par
  le navigateur d'une victime (rebinding DNS).
- Correctif : 1.24.0 (option `enableDnsRebindingProtection` avec liste blanche
  d'hôtes).
- CVSS : 8.1 (repris des sources ci-dessous).
- Références :
  - https://nvd.nist.gov/vuln/detail/CVE-2025-66414
  - https://github.com/advisories/GHSA-w48q-cv73-mx4w
- Reproduction labo : `targets/mcp-dnsrebind-vuln` (SDK 1.23.0) contre le
  témoin `targets/mcp-dnsrebind-patched` (SDK 1.24.0, protection active).
  Contraste attendu : 200 sur Host usurpé côté vulnérable, 403 côté corrigé.

## CVE-2026-49257 : confused deputy (mcp-pinot)

- Composant : serveur MCP `mcp-pinot`, versions antérieures à 3.1.0.
- Nature : par configuration par défaut (OAuth désactivé, écoute sur
  `0.0.0.0:8080`), la totalité des outils d'accès à Apache Pinot est exposée
  sans authentification. Le serveur relaie les requêtes vers Pinot avec ses
  propres identifiants : un appelant non authentifié détourne cette autorité
  de confiance (confused deputy).
- Correctif : 3.1.0.
- CVSS : 10.0 (repris de la source projet ci-dessous).
- Références :
  - https://nvd.nist.gov/vuln/detail/CVE-2026-49257
  - Dépôt projet : https://github.com/startreedata/mcp-pinot
    (issue 90, PR 95, commit 1c7d3f9)
- Note de vérification : les anciennes citations `GHSA-73cv-556c-w3g6` et
  `PYSEC-2026-410`, présentes dans une version antérieure du dépôt, ont été
  retirées car NON VÉRIFIÉES (introuvables publiquement au moment de la
  rédaction). À confronter de nouveau à NVD/GHSA avant publication.
- Reproduction labo : `targets/mcp-pinot-vuln` (3.0.1) avec `targets/fake-pinot`
  comme serveur Pinot instrumenté (preuve du relais par les journaux).

## Rappel de périmètre

Toutes ces cibles tournent exclusivement en local (127.0.0.1, réseau
`mcp-sentinel-net`). Les sondes de détection de MCP-SENTINEL sont strictement
passives (lecture de captures ou de journaux, aucune émission de paquet).
