# Références des vulnérabilités et de la spécification, MCP-RachiDAR

Ce fichier est la source unique des vulnérabilités reproduites dans le labo et
des exigences de la spécification MCP sur lesquelles reposent nos règles.
Tout autre fichier (README, règles Sigma, Dockerfiles, dashboard) renvoie ici
plutôt que de recopier les identifiants, pour éviter les divergences.

Principe d'honnêteté : chaque élément ci-dessous a été vérifié le 2026-10-24
sur une source primaire (NVD via son API, base GitHub Advisory, OSV, dépôt du
projet concerné, site officiel de la spécification). Un score CVSS n'a de sens
qu'avec sa version (3.1 ou 4.0) et son auteur (NVD ou CNA, ici GitHub) : les
deux sont donc toujours indiqués. Ce qui n'a pas pu être vérifié est marqué
NON VÉRIFIÉ.

## CVE-2025-49596 : absence d'authentification (MCP Inspector)

- Composant : MCP Inspector (outil de débogage), versions antérieures à 0.14.1.
- Nature (NVD) : absence d'authentification entre le client Inspector et son
  proxy ; des requêtes non authentifiées peuvent lancer des commandes MCP sur
  stdio, d'où une exécution de code à distance.
- Correctif : 0.14.1 (authentification par défaut et validation d'origine).
- CVSS : 9.4, CVSS 4.0, attribué par la CNA GitHub (statut NVD « Deferred » au
  2026-10-24 : pas de score NIST propre).
- Publication NVD : 2025-06-13.
- Références :
  - https://nvd.nist.gov/vuln/detail/CVE-2025-49596
  - https://github.com/advisories/GHSA-7f8r-222p-6f5g
- Reproduction labo : `targets/mcp-inspector-vuln` (0.13.0) contre le témoin
  `targets/mcp-inspector-patched` (0.14.1). Contraste MESURÉ sur le proxy
  (port 6277), requêtes sans jeton : vulnérable 500 (`GET /sse`) et 404
  (`POST /message`), corrigé 401 dans les deux cas. Rejoué le 2026-12-19
  (`scripts/reproduire_cve.sh`) : avec une commande valable (`command=true`), la version
  vulnérable répond 200 au lieu de 500, parce que la commande s'exécute ; le 500 venait d'une
  commande absente. Dans les deux cas, la requête sans jeton est traitée. Capture réelle dans le
  corpus (`heritee-inspector-cve-2025-49596`), script
  `scripts/generer_trafic_inspector.sh`. Les Dockerfiles invoquent le binaire
  épinglé `mcp-inspector` (et non `npx`, qui retéléchargeait la dernière
  version et faussait la preuve).

## CVE-2025-66414 : rebinding DNS (SDK MCP TypeScript)

- Composant : SDK MCP TypeScript, versions antérieures à 1.24.0.
- Nature (NVD) : la protection contre le rebinding DNS n'est pas activée par
  défaut pour les serveurs HTTP ; un serveur local sans authentification peut
  être contacté par une page malveillante via le navigateur de la victime.
- Correctif : 1.24.0 (option `enableDnsRebindingProtection` avec liste blanche
  d'hôtes).
- CVSS : deux scores coexistent et ne doivent pas être confondus :
  - 8.1, CVSS 3.1, attribué par NVD
    (`CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:H/I:H/A:N`) ;
  - 7.6, CVSS 4.0, attribué par la CNA GitHub.
  Le README cite 8.1 : c'est le score NVD en CVSS 3.1.
- Publication NVD : 2025-12-02.
- Références :
  - https://nvd.nist.gov/vuln/detail/CVE-2025-66414
  - https://github.com/advisories/GHSA-w48q-cv73-mx4w
- Reproduction labo : `targets/mcp-dnsrebind-vuln` (SDK 1.23.0) contre le
  témoin `targets/mcp-dnsrebind-patched` (SDK 1.24.0, protection active).
  Contraste attendu : 200 sur Host usurpé côté vulnérable, 403 côté corrigé.

## CVE-2026-49257 : confused deputy (mcp-pinot)

- Composant : serveur MCP `mcp-pinot` (paquet PyPI `mcp-pinot-server`),
  versions 3.0.1 et antérieures.
- Nature (NVD) : par défaut, serveur HTTP MCP lié à `0.0.0.0:8080` sans
  authentification ; tous les outils (exécution SQL, création de schéma,
  modification de configuration de table) sont joignables par tout appelant
  du réseau. Le serveur relaie ces appels avec ses propres identifiants
  Pinot : confused deputy donnant lecture et écriture complètes sur le
  cluster Pinot configuré.
- Faiblesse : CWE-306 (absence d'authentification pour une fonction critique).
- Correctif : 3.1.0, publiée le 2026-05-25 (PR 95 fusionnée le même jour,
  commit 1c7d3f9). Le correctif lie le serveur à 127.0.0.1 par défaut et
  refuse une exposition hors boucle locale sans OAuth.
- CVSS : 10.0, CVSS 3.1, attribué par la CNA GitHub
  (`CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H`). Statut NVD au 2026-10-24 :
  « Deferred » (pas d'analyse NIST propre).
- Publication : avis GitHub publié le 2026-06-26 ; entrée NVD publiée le
  2026-06-18 (dernière modification le 2026-06-23).
- Références :
  - https://nvd.nist.gov/vuln/detail/CVE-2026-49257
  - https://github.com/advisories/GHSA-73cv-556c-w3g6
    (également https://github.com/startreedata/mcp-pinot/security/advisories/GHSA-73cv-556c-w3g6)
  - https://osv.dev/vulnerability/PYSEC-2026-410 (alias OSV/PyPA du même CVE)
  - Issue : https://github.com/startreedata/mcp-pinot/issues/90
  - PR : https://github.com/startreedata/mcp-pinot/pull/95
  - Commit : https://github.com/startreedata/mcp-pinot/commit/1c7d3f9cd384854bf72c127d230bdb32299475ad
  - Version corrigée : https://github.com/startreedata/mcp-pinot/releases/tag/v3.1.0
  - Base tierce citée par le relecteur : https://vulert.com/vuln-db/CVE-2026-49257
- Pages et API consultées pour la vérification (2026-10-24), à rouvrir d'un clic :
  - page GitHub de l'avis : https://github.com/advisories/GHSA-73cv-556c-w3g6
  - API GitHub de l'avis (CVSS, versions, alias) : https://api.github.com/advisories/GHSA-73cv-556c-w3g6
  - page OSV : https://osv.dev/vulnerability/PYSEC-2026-410
  - API OSV (alias GHSA et CVE) : https://api.osv.dev/v1/vulns/PYSEC-2026-410
  - API NVD : https://services.nvd.nist.gov/rest/json/cves/2.0?cveId=CVE-2026-49257
- Correction d'une erreur de la mission 1 : `GHSA-73cv-556c-w3g6` et
  `PYSEC-2026-410` avaient été retirés comme « introuvables ». Ils existent
  bien (vérifiés le 2026-10-24 sur l'API GitHub Advisory et l'API OSV, qui les
  donnent comme alias de CVE-2026-49257). Ils sont rétablis.
- Reproduction labo : `targets/mcp-pinot-vuln` (3.0.1) avec `targets/fake-pinot`
  comme serveur Pinot instrumenté (preuve du relais par les journaux).

## Spécification MCP, révision 2026-07-28, transport Streamable HTTP

Source : https://modelcontextprotocol.io/specification/2026-07-28/basic/transports/streamable-http
(consultée le 2026-10-24, relue le 2026-10-29). Tous les points ci-dessous (en-tête
MCP-Protocol-Version devant égaler le `_meta` du corps sinon 400 HeaderMismatch
-32020, en-têtes Mcp-Method / Mcp-Name, sections Protocol Version Header et
Server Validation, méthode server/discover, fonctionnement sans état) ont été
confirmés mot pour mot sur la page officielle, y compris l'exemple de corps
portant `io.modelcontextprotocol/protocolVersion`. Compléments :
https://modelcontextprotocol.io/specification/2026-07-28/basic/versioning et
https://modelcontextprotocol.io/specification/2026-07-28/basic/transports.

Ce que la spécification exige, et ce qui en découle pour la détection réseau :

1. En-tête `MCP-Protocol-Version` : OBLIGATOIRE (MUST) sur chaque POST vers
   l'endpoint MCP. Sa valeur DOIT égaler le champ
   `io.modelcontextprotocol/protocolVersion` du `_meta` du corps. Sinon : rejet
   `400 Bad Request` avec l'erreur JSON-RPC `HeaderMismatch`. Version non
   supportée : `400` et `UnsupportedProtocolVersionError` (code -32022, champ
   `data.supported`). Un serveur qui accepte les clients antérieurs à
   2025-06-18 PEUT traiter l'absence de l'en-tête comme la version 2025-03-26 ;
   sinon il DOIT rejeter la requête.
2. En-tête `Mcp-Method` : OBLIGATOIRE pour toutes les requêtes ; il recopie le
   champ `method` du corps JSON-RPC.
3. En-tête `Mcp-Name` : OBLIGATOIRE pour `tools/call`, `resources/read` et
   `prompts/get` ; il recopie `params.name` (outil, prompt) ou `params.uri`
   (ressource). Une valeur non représentable en ASCII simple est encodée
   `=?base64?...?=` ; le serveur DOIT la décoder avant de comparer.
4. En-têtes `Mcp-Param-{Nom}` : facultatifs côté serveur (annotation
   `x-mcp-header` dans le schéma d'un outil), obligatoires côté client quand
   l'annotation existe.
5. Validation serveur : un serveur qui traite le corps DOIT rejeter une
   requête dont les en-têtes contredisent le corps, ou dont un en-tête
   standard requis manque ou est mal formé : `400 Bad Request` et erreur
   JSON-RPC code `-32020` (`HeaderMismatch`). Justification donnée par la
   spécification : éviter qu'un répartiteur de charge route sur l'en-tête
   pendant que le serveur exécute selon le corps. C'est le fondement de
   l'alerte `DESYNC_EN_TETE_CORPS` (voir docs/DESYNC.md).
6. Fonctionnement sans état : plus de poignée de main `initialize` ni de
   sessions au niveau du protocole. Chaque requête porte sa version, l'identité
   du client et ses capacités dans `_meta`. Le flux GET et l'en-tête
   `Mcp-Session-Id` sont retirés : un serveur uniquement 2026-07-28 DEVRAIT
   répondre `405` à GET et DELETE et ignorer `Mcp-Session-Id`. La méthode
   `server/discover` est OBLIGATOIRE côté serveur.
7. Époques : « moderne » (2026-07-28 et après, métadonnées par requête) et
   « héritée » (2025-11-25 et avant, poignée de main `initialize`). Un serveur
   « double époque » choisit le comportement selon la première requête :
   `_meta` moderne, servi sans état ; `initialize`, sémantique héritée.
8. Sécurité : le serveur DOIT valider l'en-tête `Origin` (rebinding DNS) et
   répondre `403` si celui-ci est présent et invalide ; il DEVRAIT se lier à
   127.0.0.1 en local et DEVRAIT implémenter une authentification.

Écarts entre la consigne de mission et la spécification (la spécification
fait foi) :

- La consigne parle d'en-têtes « Mcp-Method, Mcp-Name » sans préciser leur
  portée : la spécification rend `Mcp-Name` obligatoire seulement pour trois
  méthodes (`tools/call`, `resources/read`, `prompts/get`), pas pour toutes.
- La consigne parle de rejet sans code : la spécification impose précisément
  `400` et le code JSON-RPC `-32020` (`HeaderMismatch`).
- La spécification exige la validation d'`Origin`, pas de `Host`. Notre règle
  `REBINDING_DNS` observe `Host` (ce que corrige CVE-2025-66414 dans le SDK) ;
  les deux signaux sont complémentaires et la règle reste valable.
- Les notifications client vers serveur sur Streamable HTTP ne sont pas
  définies par cette révision (« header requirements for notification POSTs
  are not defined ») : nos règles ne doivent pas exiger d'en-têtes sur elles.

Implémentations officielles de la révision 2026-07-28 (vérifiées le
2026-10-24 dans les notes de version) : SDK Python `mcp` à partir de 2.0.0
(publié le 2026-07-28 ; 2.3.0 publié le 2026-10-02 ajoute la validation des
`Mcp-Param-*` par nom d'outil) ; SDK TypeScript scindé en
`@modelcontextprotocol/server` 2.x (la ligne `@modelcontextprotocol/sdk` 1.x
reste sur l'ancienne époque).

Correction vérifiée (M5.5, 2026-10-29) : le README du SDK TypeScript v2 annonce
« implementing the 2026-07-28 MCP spec », MAIS la version stable publiée 2.4.0
négocie au plus 2025-11-25. Constantes lues dans le paquet installé :
`LATEST_PROTOCOL_VERSION = 2025-11-25`,
`SUPPORTED_PROTOCOL_VERSIONS = [2025-11-25, 2025-06-18, 2025-03-26, 2024-11-05,
2024-10-07]`, `DEFAULT_NEGOTIATED = 2025-03-26`. Le code 2026-07-28 est présent
mais inactif par défaut, et ne s'active pas via `supportedProtocolVersions`
(garde « version future inconnue »). Pour le SDK TypeScript, la mention
« implémente 2026-07-28 » est donc NON VÉRIFIÉE au niveau du comportement
négocié de la 2.4.0 ; seul le SDK Python a été vu négocier réellement
2026-07-28 (voir docs/CONFORMITE.md).

## Guides et référentiels

- NSA Artificial Intelligence Security Center, avec le Software Engineering
  Institute de Carnegie Mellon University, « Model Context Protocol (MCP):
  Security Design Considerations for AI-Driven Automation », Cybersecurity
  Information Sheet U/OO/6030316-26, PP-26-1834, mai 2026, version 1.0.
  https://www.nsa.gov/Portals/75/documents/Cybersecurity/CSI_MCP_SECURITY.pdf
  (titre, identifiants, date et version vérifiés dans le PDF par AGRO le
  2026-10-27 ; communiqué de la NSA du 2026-05-20). Analyse dans
  docs/ETAT_DE_L_ART.md.
- OWASP MCP Top 10, MCP09:2025 « Shadow MCP Servers » :
  https://owasp.org/www-project-mcp-top-10/2025/MCP09-2025%E2%80%93Shadow-MCP-Servers

## Base de vulnérabilités OSV (9B.1)

- Exports OSV : https://osv-vulnerabilities.storage.googleapis.com/npm/all.zip et
  https://osv-vulnerabilities.storage.googleapis.com/PyPI/all.zip (publiés le
  2026-11-12, téléchargés le même jour ; empreintes dans datasets/osv-mcp/README.md).
- Sources et licences, vérifiées le 2026-11-12 sur https://google.github.io/osv.dev/data/ :
  GitHub Advisory Database (CC-BY 4.0, https://github.com/github/advisory-database),
  PyPI Advisory Database (CC-BY 4.0, https://github.com/pypa/advisory-database),
  OpenSSF Malicious Packages (Apache 2.0, https://github.com/ossf/malicious-packages).
- Identité annoncée par un serveur : `_meta["io.modelcontextprotocol/serverInfo"]`,
  spécification MCP révision 2026-07-28, page « Overview » (Basic), section
  « Per-response protocol fields » : « self-reported by the sender and are not
  verified by the protocol » (lue le 2026-11-12).

## Travaux voisins vérifiés pour l'audit du 2026-12-19

- Sandeep Kumar Anuguthala, « Shadow MCP: Detecting and Governing Unauthorized AI Tool Servers in
  Enterprise Environments », Journal of Advances in Developmental Research (IJAIDR), vol. 17, n° 1,
  publié le 2026-05-09, DOI 10.71097/IJAIDR.v17.i1.2034
  (https://www.ijaidr.com/research-paper.php?id=2034). Texte COMPLET lu le 2026-12-19 (PDF, 21 pages).
  Ce qui compte pour nous : Zeek passif au périmètre, osquery et journaux d'identité ; la couche
  réseau n'utilise QUE des métadonnées (rythme des connexions, certificats TLS, DNS) et ne lit pas
  les messages MCP ; banc de 2 agents et 8 serveurs, 5 injections ; le texte dit le cadre « released
  as open source », mais aucun dépôt n'est donné et la section Data availability dit code et données
  « upon reasonable request ». Prudence : la revue affiche un facteur d'impact de 9,71 non vérifiable ;
  ses chiffres (F1 = 1,00) ne sont pas repris dans notre article.
- arXiv:2609.19091 (Sohail, « When Agents Look Like Beacons: NIDS Evasion by Model Context Protocol
  Traffic », v1 du 2026-09-16, cs.CR) : déjà cité (clé sohail2026beacons) ; page relue le 2026-12-19.
- Cloudflare, « How Cloudflare detects MCP traffic and helps secure it » (blog, 2026-08-14,
  https://blog.cloudflare.com/mcp-security-updates/), relu le 2026-12-19 : reconnaissance de MCP par
  l'en-tête MCP-Protocol-Version dans le trafic dont le TLS est inspecté (confirmé) ; blocage du
  trafic MCP qui n'est pas passé par le portail, seulement sur les chemins gérés, et Cloudflare
  précise qu'il faut aussi un serveur qui refuse les requêtes directes. L'article a été nuancé.

## Évasion des capteurs réseau

- Thomas H. Ptacek et Timothy N. Newsham, « Insertion, Evasion, and Denial of Service: Eluding Network
  Intrusion Detection », Secure Networks, Inc., janvier 1998. Auteurs, titre, éditeur et date vérifiés le
  2026-12-16 par une recherche web (notice et copie DTIC : https://apps.dtic.mil/sti/pdfs/ADA391565.pdf) ;
  le texte complet n'a pas été relu à cette occasion.

## Rappel de périmètre

Toutes ces cibles tournent exclusivement en local (127.0.0.1, réseau
`mcp-sentinel-net`). Les sondes de détection de MCP-RachiDAR sont strictement
passives (lecture de captures ou de journaux, aucune émission de paquet).
