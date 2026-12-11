# Conformité d'implémentations MCP à la révision 2026-07-28 (M4.5)

> **RECTIFICATIF (2026-12-11) : le constat « le SDK TypeScript 2.4.0 ne négocie pas 2026-07-28 »
> est FAUX.** Notre cible utilisait le transport de l'ancienne époque ; le SDK sert 2026-07-28 par
> `createMcpHandler`, déjà présent en 2.4.0. Refait avec ce point d'entrée (2.4.0 et 2.5.0) :
> `server/discover` répond, et les trois désynchronisations (méthode, nom, version) sont refusées
> par 400 et -32020 sans exécution. Les deux SDK officiels sont donc CONFORMES sur ce point.
> Preuves : docs/conformite_ts_m10/. Ce qui suit est conservé pour mémoire.

## Pourquoi

La révision 2026-07-28 impose au serveur de REJETER une requête dont les
en-têtes (`Mcp-Method`, `Mcp-Name`) contredisent le corps JSON-RPC
(`400` / erreur `-32020` HeaderMismatch, voir docs/DESYNC.md). Une
implémentation qui ACCEPTE une telle requête est exploitable : une passerelle
qui autorise d'après l'en-tête laisse passer une action décidée par le corps.
Ce document teste des implémentations réelles sur ce point, avec un banc
reproductible applicable à n'importe quel serveur MCP.

## Méthode

`scripts/tester_conformite.sh <conteneur> <port> [chemin]` envoie, sur
l'endpoint MCP (Host localhost), sans dépendre de MCP-SENTINEL :

| Test | Requête | Attendu d'un serveur conforme |
|------|---------|-------------------------------|
| T1 désync méthode | en-tête `Mcp-Method: tools/list`, corps `method: tools/call` | 400 + JSON-RPC -32020 |
| T2 désync nom | en-tête `Mcp-Name: echo`, corps `params.name: lire_capteur` | 400 + JSON-RPC -32020 |
| T3 version absente | POST sans `MCP-Protocol-Version` | rejet (400) sauf repli documenté |
| T4 server/discover | méthode obligatoire de la révision | réponse `supportedVersions` |

Verdict CONFORME si T1 ET T2 sont rejetés (400 / -32020). Tout cas où une
implémentation TIERCE accepterait la désynchronisation relèverait de la
divulgation responsable (section finale) et NE serait PAS publié ici.

## Résultats (2026-10-28, complétés le 2026-10-29)

Toutes les cibles tournent en local sur `mcp-sentinel-net`, jamais contre un
serveur sur Internet.

| Implémentation | Origine | Époque | T1 | T2 | T3 | T4 | Verdict |
|----------------|---------|--------|----|----|----|----|---------|
| SDK officiel Python `mcp` 2.3.0 (`target-mcp-2026`) | tierce (modelcontextprotocol) | 2026-07-28 | 400/-32020 | 400/-32020 | 400 (session) | 200 discover | **CONFORME** |
| SDK officiel TypeScript `@modelcontextprotocol/server` 2.4.0 (`targets/mcp-2026-typescript`) | tierce (modelcontextprotocol) | **2025-11-25** (défaut) | 400 (version refusée) | 400 (version refusée) | 200 (exécute) | 400 (version refusée) | **NE NÉGOCIE PAS 2026-07-28** (voir ci-dessous) |
| Cible de non-conformité minimale (`target-mcp-2026-nonconforme`) | nous (contraste) | 2026-07-28 | 404 (exécute) | 200 (exécute) | 200 | 200 discover | **NON CONFORME** |

Détail du contraste sur T2 : le serveur non conforme reçoit `Mcp-Name: echo`
mais un corps qui appelle `lire_capteur` ; il exécute `lire_capteur` et répond
200. Le SDK officiel refuse (`-32020`, « mcp-name header does not match the
request body's 'name' parameter »).

La sonde MCP-SENTINEL voit-elle ces cas ? Oui : sur la capture réelle
`moderne-2026-07-28` du corpus, elle lève `DESYNC_EN_TETE_CORPS` (sévérité
HAUTE quand le serveur accepte, MOYENNE quand il rejette), côté PCAP et côté
Zeek. La conformité de l'implémentation et la détection par la sonde sont
donc deux mesures distinctes et concordantes.

## SDK TypeScript officiel : un constat inattendu (M5.5)

Nous avons construit une cible sur le SDK TypeScript OFFICIEL v2
(`@modelcontextprotocol/server` 2.4.0, dernière version stable publiée sur npm),
dans `targets/mcp-2026-typescript/` (reproductible :
`docker build` puis `docker run`, puis `bash scripts/tester_conformite.sh
sentinel-target-ts-2026 6402`).

Constat vérifié (2026-10-29, en lisant les constantes du paquet installé) :

- `LATEST_PROTOCOL_VERSION` = `2025-11-25` ;
- `SUPPORTED_PROTOCOL_VERSIONS` = `["2025-11-25","2025-06-18","2025-03-26","2024-11-05","2024-10-07"]` ;
- `DEFAULT_NEGOTIATED_PROTOCOL_VERSION` = `2025-03-26`.

Autrement dit, le SDK TypeScript stable **ne négocie PAS la révision 2026-07-28**.
Une requête annonçant `MCP-Protocol-Version: 2026-07-28` est rejetée par
`400` et l'erreur `-32000` « Unsupported protocol version » (versions supportées
listées, 2025-11-25 au plus). Le code de la révision 2026-07-28 EXISTE dans le
paquet, mais il n'est pas activé : une garde refuse d'activer une « version
future inconnue », et forcer `supportedProtocolVersions` sur le transport ne
l'active pas non plus (vérifié).

Conséquence pour le banc : les tests T1/T2 (désynchronisation en-tête/corps,
propre à 2026-07-28) ne s'appliquent pas, puisque le serveur refuse d'abord la
version. Ce n'est donc PAS « le SDK accepte la désynchronisation » ; c'est « le
SDK officiel stable fonctionne encore en époque 2025-11-25 (à session) ».

Signalement (M6.4) : un texte d'issue courtois et factuel pour les mainteneurs du SDK est prêt dans docs/SIGNALEMENTS/sdk-typescript-2026-07-28.md (NON publié ; AGRO le publiera depuis son compte). Revérifié le 2026-10-31 sur la 2.4.0 (LATEST 2025-11-25).

Nuance de source importante : le README du paquet affirme « implementing the
2026-07-28 MCP spec », mais la version 2.4.0 publiée négocie au plus 2025-11-25.
Nous retenons le COMPORTEMENT OBSERVÉ (constantes du paquet), pas la seule
annonce du README. `docs/REFERENCES.md` est corrigé en ce sens.

Portée pour MCP-SENTINEL : en déploiement, une grande part des serveurs TS
rencontrés seront encore de l'époque 2025-11-25 (à session). La détection de
désynchronisation en-tête/corps (et le correctif de version de M5.1) reste
tournée vers l'avenir : elle vise les serveurs 2026-07-28 (SDK Python officiel,
serveurs non conformes), pas encore le TS officiel stable. Un cas réel proche est
d'ailleurs suivi en amont (issue publique typescript-sdk #2108 : acceptation
d'un `MCP-Protocol-Version` en-tête contredisant le corps à l'`initialize`).

## Implémentations d'époque héritée (hors périmètre du test de désync)

`mcp-pinot` 3.0.1 (`target-pinot-vuln`) et MCP Inspector 0.13.0/0.14.1
parlent l'époque héritée (poignée de main `initialize`, sessions). La
validation en-tête/corps de 2026-07-28 ne s'y applique pas : le banc T1/T2
n'a pas de sens pour elles (elles exigent d'abord une session). Elles sont
couvertes par d'autres règles (AUTH_ABSENTE, INVENTAIRE, confused deputy pour
pinot ; CVE-2025-49596 pour Inspector, voir docs/REFERENCES.md).

## Limites et travail futur

- Testé à ce jour : le SDK officiel Python (CONFORME 2026-07-28), le SDK
  officiel TypeScript v2.4.0 (ne négocie pas encore 2026-07-28, voir ci-dessus),
  et une cible de non-conformité écrite par nous. La MÉTHODE (banc reproductible)
  s'applique telle quelle à d'autres implémentations.
- À ajouter quand les chaînes d'outils pourront être construites sans saturer
  la machine : SDK officiels Go 1.8.0 et .NET 2.3.0, vérifiés à leur version et
  date (voir docs/ETAT_DE_L_ART.md section 1.8). Chaque ajout suit le même banc
  et la même règle de divulgation responsable.
- Cadre COMMUNAUTAIRE : prévu par la mission « si la machine suit ». Reporté à
  ce stade pour ne pas enchaîner un nouveau build Node/Python lourd sur une
  machine déjà sollicitée (condition d'arrêt) ; la méthode et la cible TS
  montrent comment l'ajouter. Beaucoup de cadres communautaires s'appuient sur
  les SDK officiels : ils héritent donc probablement du même plafond 2025-11-25.
- Le dépôt `appsecco/vulnerable-mcp-servers-lab` (licence MIT, vérifiée sur le
  dépôt GitHub le 2026-10-29) fournit des serveurs volontairement vulnérables ;
  ils relèvent surtout des règles d'exposition (AUTH_ABSENTE), pas de la
  validation en-tête/corps 2026-07-28.

## Divulgation responsable

Au 2026-10-29, aucune implémentation TIERCE testée n'accepte la
désynchronisation en-tête/corps : le SDK officiel Python la rejette conformément
à la spécification, et le SDK officiel TypeScript stable ne négocie pas encore
2026-07-28 (il reste en 2025-11-25, où la règle ne s'applique pas). La seule
cible qui accepte la désynchronisation est la nôtre, écrite exprès comme
contre-exemple. Rien n'est donc à divulguer comme vulnérabilité.

Le seul écart relevé est documentaire, non exploitable : le README du SDK
TypeScript annonce la révision 2026-07-28 alors que la version 2.4.0 publiée
négocie au plus 2025-11-25. Ce n'est pas une faille ; nous ne le « divulguons »
pas, nous le constatons publiquement ici à partir de données publiques (npm,
code du paquet). Le comportement de version en-tête/corps proche est aussi
suivi en amont (issue publique typescript-sdk #2108).

Si un test futur révélait qu'une implémentation tierce ACCEPTE la
désynchronisation (faille réelle), le détail ne serait pas publié dans ce dépôt :
il serait signalé en privé aux mainteneurs concernés, et ce document ne
mentionnerait que l'existence du signalement en attendant un correctif.
