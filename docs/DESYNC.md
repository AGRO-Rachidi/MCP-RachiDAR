# Désynchronisation en-tête / corps (DESYNC_EN_TETE_CORPS)

## Pourquoi cela compte

Depuis la révision 2026-07-28, le transport Streamable HTTP de MCP recopie
des champs du corps JSON-RPC dans des en-têtes HTTP : `Mcp-Method` (la
méthode) et `Mcp-Name` (l'outil, le prompt ou l'URI de ressource). Le but est
que les intermédiaires (répartiteurs de charge, passerelles, pare-feu
applicatifs, outils d'observabilité) puissent router et filtrer **sans lire
le corps**.

Cela crée deux sources de vérité pour la même requête :

```
client ──► passerelle ──────────────► serveur MCP
           lit l'EN-TÊTE               exécute le CORPS
           "Mcp-Name: lire_capteur"    "name": "arreter_ligne"
           -> autorisé par la règle    -> la ligne s'arrête
```

Si l'en-tête dit une chose et le corps une autre, la passerelle autorise ce
qu'elle croit voir, et le serveur exécute autre chose. C'est la même famille
de problèmes que la contrebande de requêtes HTTP (HTTP request smuggling) :
deux composants qui n'interprètent pas la même requête de la même façon.

La spécification l'anticipe et l'interdit (section *Server Validation*,
https://modelcontextprotocol.io/specification/2026-07-28/basic/transports/streamable-http) :

> Servers that process the request body MUST reject requests where the values
> specified in the headers do not match the corresponding values in the
> request body. This prevents potential security vulnerabilities when
> different components in the network rely on different sources of truth
> (e.g., a load balancer routing on the header value while the MCP server
> executes based on the body value).

Le rejet attendu est `400 Bad Request` avec l'erreur JSON-RPC `-32020`
(`HeaderMismatch`). La spécification demande aussi aux intermédiaires qui
filtrent sur les en-têtes de refuser les requêtes d'une version antérieure,
où cette validation n'est pas garantie.

## Ce que fait MCP-SENTINEL

Pour chaque requête, la sonde compare (`mcp_common.verifier_desync`) :

- `Mcp-Method` avec le champ `method` du corps ;
- `Mcp-Name` avec `params.name` (`tools/call`, `prompts/get`) ou
  `params.uri` (`resources/read`), après décodage du format sentinelle
  `=?base64?...?=` exigé par la spécification ;
- `MCP-Protocol-Version` (en-tête) avec la version portée par le corps
  (`params._meta` `io.modelcontextprotocol/protocolVersion`), quand les deux
  sont présents. Ajout postérieur au gel M5.1 : le jeu de test à l'aveugle a
  montré que la validation ci-dessus (« the values specified in the headers »)
  ne vise pas que `Mcp-Method` / `Mcp-Name` (voir docs/EVALUATION.md, S09).

Toute contradiction lève `DESYNC_EN_TETE_CORPS`. La **sévérité dépend de la
réponse du serveur**, lue dans le même flux TCP :

| Réponse du serveur | Sévérité | Lecture pour l'analyste |
|--------------------|----------|-------------------------|
| 2xx (acceptée) | HAUTE | le serveur a exécuté une requête qu'il devait rejeter : non-conformité, à corriger |
| autre (400 attendu) | MOYENNE | tentative visible, le serveur s'est montré conforme |
| inconnue (réponse absente de la capture) | HAUTE | prudence |

Une absence d'en-tête requis n'est pas une contradiction et n'est pas traitée
par cette règle.

Depuis M4.1, ce principe (sévérité modulée par la réponse) s'applique à
toutes les alertes, avec un champ `resultat` (ACCEPTE, REJETE, INCONNU) :
voir docs/SEVERITE.md.

Règle Sigma : `rules/sigma/mcp_desync_en_tete_corps.yml` (ne remonte que la
sévérité HAUTE). Correspondance ATT&CK : `docs/MITRE_MAPPING.md`.

## Banc d'essai du labo

Les mêmes requêtes sont envoyées à deux cibles (réseau `mcp-sentinel-net`
uniquement) :

- `target-mcp-2026` : **SDK officiel Python mcp 2.3.0**, témoin conforme ;
- `target-mcp-2026-nonconforme` : **cible de non-conformité minimale**
  écrite par nous (bibliothèque standard), qui exécute le corps sans regarder
  les en-têtes. Elle ne représente aucun produit réel : elle incarne le
  comportement que la spécification interdit.

Requêtes et résultats réels (capture `tests/fixtures/mcp-2026.pcap`,
2026-10-24, script `scripts/generer_trafic_2026.sh`) :

| Scénario | En-têtes | Corps | SDK officiel | Non conforme | Alerte PCAP (sévérité) |
|----------|----------|-------|--------------|--------------|------------------------|
| M04 cohérent | `Mcp-Name: lire_capteur` | `lire_capteur` | 200 | 200 | aucune |
| M05 nom | `Mcp-Name: echo` | `lire_capteur` | **400** (-32020) | **200** | DESYNC (MOYENNE / HAUTE) |
| M06 méthode | `Mcp-Method: tools/list` | `tools/call` | **400** (-32020) | **200** | DESYNC (MOYENNE / HAUTE) |

Message d'erreur renvoyé par le SDK officiel pour M05 :
`mcp-name header does not match the request body's 'name' parameter`.

## Couverture par sonde

| Sonde | Mcp-Method contre corps | Mcp-Name contre corps | MCP-Protocol-Version contre corps |
|-------|-------------------------|-----------------------|-----------------------------------|
| Analyseur PCAP | oui | oui | oui |
| Zeek + zeek-mcp-sentinel | oui | **non** : le paquet ne lit dans le corps que la méthode (minimisation des données) ; M05 n'est donc pas vu côté Zeek | oui (depuis M5.1) : le paquet lit la version du `_meta` du corps (`mcp_meta_version_body`), dans la même borne de 4 Ko |

## Limites

- Trafic chiffré : sans déchiffrement TLS (ou sonde placée après la
  terminaison TLS, par exemple sur la passerelle), ni en-têtes ni corps ne
  sont visibles.
- Le banc d'essai repose sur une cible non conforme écrite par nous. La
  prévalence réelle de serveurs non conformes reste à mesurer sur des
  implémentations tierces.
- Une passerelle qui réécrit le corps sans mettre à jour les en-têtes
  produirait un faux positif (mentionné dans la règle Sigma).
