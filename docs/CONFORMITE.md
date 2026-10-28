# Conformité d'implémentations MCP à la révision 2026-07-28 (M4.5)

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

## Résultats (2026-10-28)

Toutes les cibles tournent en local sur `mcp-sentinel-net`, jamais contre un
serveur sur Internet.

| Implémentation | Origine | Époque | T1 | T2 | T3 | T4 | Verdict |
|----------------|---------|--------|----|----|----|----|---------|
| SDK officiel Python `mcp` 2.3.0 (`target-mcp-2026`) | tierce (modelcontextprotocol) | 2026-07-28 | 400/-32020 | 400/-32020 | 400 (session) | 200 discover | **CONFORME** |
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

## Implémentations d'époque héritée (hors périmètre du test de désync)

`mcp-pinot` 3.0.1 (`target-pinot-vuln`) et MCP Inspector 0.13.0/0.14.1
parlent l'époque héritée (poignée de main `initialize`, sessions). La
validation en-tête/corps de 2026-07-28 ne s'y applique pas : le banc T1/T2
n'a pas de sens pour elles (elles exigent d'abord une session). Elles sont
couvertes par d'autres règles (AUTH_ABSENTE, INVENTAIRE, confused deputy pour
pinot ; CVE-2025-49596 pour Inspector, voir docs/REFERENCES.md).

## Limites et travail futur

- Testé à ce jour : une implémentation officielle de la révision 2026-07-28
  (SDK Python) et une cible de non-conformité écrite par nous. La MÉTHODE
  (banc reproductible) s'applique telle quelle à d'autres implémentations.
- À ajouter quand les chaînes d'outils pourront être construites sans saturer
  la machine : SDK officiels d'autres langages (TypeScript
  `@modelcontextprotocol/server` 2.4.0, Go 1.8.0, .NET 2.3.0), vérifiés à leur
  version et date (voir docs/ETAT_DE_L_ART.md section 1.8). Chaque ajout suit
  le même banc et la même règle de divulgation responsable.
- Le dépôt `appsecco/vulnerable-mcp-servers-lab` (MIT) fournit des serveurs
  volontairement vulnérables ; ils relèvent surtout des règles d'exposition
  (AUTH_ABSENTE), pas de la validation en-tête/corps 2026-07-28.

## Divulgation responsable

À la date du 2026-10-28, aucune implémentation TIERCE testée n'accepte la
désynchronisation : le SDK officiel Python la rejette conformément à la
spécification. La seule cible non conforme est la nôtre, écrite exprès comme
contre-exemple. Rien n'est donc à divulguer. Si un test futur révélait qu'une
implémentation tierce accepte la désynchronisation, le détail ne serait pas
publié dans ce dépôt : il serait signalé en privé aux mainteneurs concernés,
et ce document ne mentionnerait que l'existence du signalement en attendant
un correctif.
