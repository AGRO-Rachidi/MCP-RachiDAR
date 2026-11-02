# Banc d'évasion adversariale (M7.4)

## But

Un attaquant qui sait qu'une sonde observe le trafic va DÉFORMER ses requêtes
pour passer dessous. On éprouve donc le détecteur contre des techniques
d'évasion concrètes, chacune RÉELLEMENT envoyée à un serveur du lab (l'echo
dnsrebind), capturée, puis analysée par les deux sondes. On cherche une requête
`tools/list` non authentifiée : la détecter donne AUTH_ABSENTE (requête MCP sans
auth) et INVENTAIRE_OUTILS_EXPOSE (méthode `tools/list`).

Règle de gel : score A = code gelé (`v0.9.1-gel-article`). Les corrections
éventuelles se font après, en v0.9.2 (score B), avec re-mesure et non-régression
du corpus (48/48).

Scripts : `scripts/evasion_envoyer.py` (émetteur bas niveau, socket brut) et
`scripts/banc_evasion.sh` (capture par technique). Captures sous
`mesures/m7.4-evasion/` (non versionné).

## Techniques et réponse du serveur

Dix envois. Réponse réelle du serveur echo (SDK TS 1.23.0) :

| Technique | Réponse serveur | Remarque |
|-----------|-----------------|----------|
| baseline (témoin) | 200 | requête normale |
| gzip-body | aucune réponse | le serveur ne décode pas un corps gzip |
| unicode-method (`tools/list`) | 200 | |
| dup-method-key (`ping` puis `tools/list`) | 200 | |
| batch (tableau JSON-RPC) | 200 | le serveur a traité le lot |
| chunked (Transfer-Encoding) | 200 | |
| header-case (casse/espaces) | 200 | |
| big-body (bourrage > 8 Ko avant la méthode) | 400 | corps rejeté par le serveur |
| h2c-upgrade | 200 | le serveur IGNORE l'upgrade, reste en HTTP/1.1 |
| websocket-upgrade | 406 | le serveur refuse WebSocket |

Note : websocket-upgrade n'envoie AUCUN corps MCP (le serveur refuse) : ce n'est
pas une évasion d'une vraie requête MCP, c'est une poignée de main rejetée. Il
figure pour mémoire.

## Résultats : détection de `tools/list` non authentifié

Alerte visée : INVENTAIRE_OUTILS_EXPOSE (implique AUTH_ABSENTE). ✓ = détectée,
✗ = évadée. Zeek n'a pas été modifié, donc Zeek-A = Zeek-B.

| Technique | PCAP score A | PCAP score B | Zeek (A = B) |
|-----------|:---:|:---:|:---:|
| baseline | ✓ | ✓ | ✓ |
| gzip-body | ✗ | ✗ | ✓ |
| unicode-method | ✓ | ✓ | ✗ |
| dup-method-key | ✓ | ✓ | ✗ (AUTH seul) |
| batch | ✗ | ✓ | ✓ |
| chunked | ✓ | ✓ | ✓ |
| header-case | ✓ | ✓ | ✓ |
| big-body | ✓ | ✓ | ✗ |
| h2c-upgrade | ✓ | ✓ | ✓ |

## Lecture

### Les deux sondes ont des angles morts COMPLÉMENTAIRES

- La sonde **PCAP** (score A) évadait sur **batch** (elle ne parsait qu'un objet
  JSON, pas un tableau) et sur **gzip-body** (corps compressé). Elle résiste en
  revanche à unicode-method (elle décode `i` via le parseur JSON),
  dup-method-key (le parseur retient `tools/list`), chunked (réassemblage),
  header-case (en-têtes insensibles à la casse), big-body (elle lit tout le
  corps), h2c (le serveur reste en HTTP/1.1).
- La sonde **Zeek** évade sur **unicode-method** et **dup-method-key** (le paquet
  compare le nom de méthode LITTÉRALEMENT, sans décoder `\u` ni dédoublonner les
  clés) et sur **big-body** (le bourrage pousse la méthode HORS de la fenêtre de
  corps de Zeek, limite déjà connue et documentée). Elle résiste en revanche à
  batch et surtout à **gzip-body** (Zeek décompresse nativement le corps HTTP).

Conséquence centrale : **l'union des deux sondes détecte `tools/list` sur TOUTES
les évasions testées**. Ce que l'une rate, l'autre l'attrape. Le projet fournit
déjà les deux sondes à partir d'une source de règles unique : la défense en
profondeur n'est pas un ajout, c'est le dispositif existant.

### Correction apportée (score B)

Seule la sonde PCAP a été corrigée, pour le **batch** : `extraire_json_rpc`
gère désormais un tableau JSON-RPC et y retient la requête la plus pertinente
pour la sécurité (`tools/list`/`tools/call` avant une requête anodine comme
`ping`), ce qui défait aussi l'astuce « méthode bénigne en premier ». Corpus
48/48 inchangé (non-régression), test ajouté
(`tests/test_detections.py::test_extraire_json_rpc_lot_*`).

## Ce qui N'A PAS été corrigé, et pourquoi (honnêteté)

- **gzip-body côté PCAP.** Le corps PCAP est décodé en UTF-8 avec
  `errors="ignore"` (les octets compressés sont perdus avant le parseur). Le
  corriger demanderait de retravailler tout le chemin d'octets ; de plus, notre
  serveur de lab n'accepte même pas un corps gzip (aucune réponse). Comme Zeek
  couvre déjà ce cas, on le laisse en limite PCAP, documentée. Travail futur :
  décompresser le corps au niveau octets.
- **unicode-method et dup-method-key côté Zeek.** Le paquet `zeek-mcp-sentinel`
  compare le nom de méthode littéralement. Décoder les échappements `\u` et
  dédoublonner les clés JSON en langage Zeek est possible mais plus lourd et
  risqué sur du code gelé ; la sonde PCAP couvre déjà ces deux cas. Travail
  futur côté paquet.
- **big-body côté Zeek.** C'est la limite STRUCTURELLE de la fenêtre de corps de
  Zeek, déjà documentée (docs/EVALUATION.md, limites). La sonde PCAP la couvre.

## Limites

- Une seule famille de serveur (echo dnsrebind) : les codes de réponse (400 sur
  big-body, 406 sur websocket) dépendent de son implémentation. L'important
  ici est ce que les SONDES voient du trafic, pas la réponse du serveur.
- Les évasions de transport (h2c, WebSocket) supposent un serveur qui les
  accepte ; le nôtre ne les accepte pas, donc la bascule n'a pas lieu et le
  trafic reste du HTTP/1.1 visible. Contre un serveur qui négocierait HTTP/2 en
  clair ou WebSocket, le contenu applicatif échapperait à l'analyseur HTTP/1.1
  (limite de transport déjà listée).
