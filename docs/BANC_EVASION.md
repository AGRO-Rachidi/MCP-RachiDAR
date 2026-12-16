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

Conséquence : **l'union des deux sondes détecte `tools/list` sur toutes les
évasions testées, À CONDITION QUE LES DEUX SOIENT DÉPLOYÉES sur le même
trafic.** Ce que l'une rate, l'autre l'attrape. Mais le déploiement continu
réaliste, c'est Zeek seul (la sonde PCAP sert à l'enquête hors-ligne sur une
capture) : en continu, on n'a que les angles morts de Zeek. C'est pourquoi la
mission 7-bis corrige d'abord Zeek (section suivante).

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
- **unicode-method et dup-method-key côté Zeek.** Le paquet `zeek-mcp-rachidar`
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

## Mission 7-bis (7B.2) : tableau par sonde, trois familles, priorité à Zeek

### Ce qui change par rapport à M7.4

- Trois FAMILLES de requête, chacune avec UN critère de détection :
  `tools/list` → INVENTAIRE_OUTILS_EXPOSE ; `tools/call` d'un outil interdit →
  OUTIL_NON_AUTORISE (il faut extraire le nom de l'outil) ; désynchronisation
  (en-tête `Mcp-Method: tools/list`, corps `tools/call`) → DESYNC_EN_TETE_CORPS.
  Toutes les mesures avec la politique.
- Deux techniques nouvelles : `slash-echappe` (`"tools\/list"`, JSON valide) et
  `big-body-params`. Pour la seconde : la variante `big-body` de M7.4 était
  REFUSÉE par le serveur (400, le SDK rejette la clé inconnue `_pad` à la
  racine), donc l'attaque n'aboutissait pas. `big-body-params` cache le
  bourrage dans `params._meta`, que le schéma accepte, et place `method` après
  `params` : le serveur l'accepte (200). L'évasion par gros corps est donc
  réellement praticable.
- Pour la désynchronisation, la clé dupliquée RECOPIE l'en-tête en premier
  (`"method":"tools/list","method":"tools/call"`) : une sonde qui lit la
  première clé croit l'en-tête cohérent, alors que le serveur exécute la
  dernière.
- 36 envois réels (3 familles × 12 techniques) au serveur echo du lab. Scripts :
  `FAMILLES="liste appel desync" SORTIE=mesures/m7b2-evasion bash
  scripts/banc_evasion.sh`, puis `python scripts/analyser_evasion.py
  mesures/m7b2-evasion`.

Réponse du serveur : 200 pour toutes les techniques, sauf `gzip-body` (aucune
réponse, le serveur ne décode pas un corps gzip), `big-body` (400) et
`websocket-upgrade` (406). `websocket-upgrade` n'envoie aucun corps MCP : SANS
OBJET (s.o.) pour la détection, il ne compte pas comme évasion.

### Score A (code de détection v0.9.2, avant correction)

✓ = critère détecté ; ✗ = évadé ; « MCP vu » = la requête est reconnue comme
MCP (AUTH_ABSENTE) mais le critère manque.

| Technique | liste : PCAP | liste : Zeek | appel : PCAP | appel : Zeek | desync : PCAP | desync : Zeek |
|---|---|---|---|---|---|---|
| baseline (témoin) | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ |
| gzip-body | ✗ | ✓ | ✗ | ✓ | ✗ | ✓ |
| unicode-method | ✓ | ✗ | ✓ | ✗ | ✓ | ✓ |
| slash-echappe | ✓ | ✗ | ✓ | ✗ | ✓ | ✓ |
| dup-method-key | ✓ | ✗ (MCP vu) | ✓ | ✗ (MCP vu) | ✓ | ✗ (lu comme tools/list) |
| batch | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ |
| chunked | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ |
| header-case | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ |
| big-body | ✓ | ✗ | ✓ | ✗ | ✓ | ✗ (MCP vu) |
| big-body-params | ✓ | ✗ | ✓ | ✗ | ✓ | ✗ (MCP vu) |
| h2c-upgrade | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ |
| websocket-upgrade | s.o. | s.o. | s.o. | s.o. | s.o. | s.o. |

Sur les 10 évasions applicables : PCAP 9/10 dans chaque famille ; Zeek 5/10
(liste), 5/10 (appel), 7/10 (desync).

Cas le plus grave du score A : désynchronisation par clé dupliquée. Zeek ne lève
aucune désynchronisation ET croit voir un `tools/list` anodin (il lève
INVENTAIRE), alors que le serveur exécute `tools/call`. C'est exactement ce
qu'une passerelle qui filtre sur l'en-tête laisserait passer.

Une désynchronisation en unicode ou en barre oblique échappée restait détectée
par Zeek au score A, mais pour une mauvaise raison : il comparait l'en-tête à une
valeur NON décodée, toujours différente. Par le même mécanisme (déduction du
code, non mesurée), il aurait levé une FAUSSE désynchronisation sur une requête
cohérente dont la méthode du corps était échappée.

### Correction du paquet Zeek (score B)

Zeek étant la voie de déploiement continu, ses angles morts sont corrigés en
priorité, dans `zeek-mcp-rachidar/scripts/main.zeek` :

1. **Décodage** des échappements JSON `\/` et `\u00XX` dans toutes les valeurs
   extraites (méthode, nom d'outil, versions).
2. **Clé dupliquée** : si le corps contient au moins deux clés `method`, un
   parcours qui suit les chaînes et l'imbrication retient la clé du niveau racine
   que le serveur exécute (la dernière pour un objet, la première méthode
   notable pour un lot, comme la sonde PCAP). Nouveau champ journalisé
   `mcp_methode_dupliquee`. Le parcours n'est lancé qu'en présence de deux clés
   `method` : le trafic ordinaire garde le chemin rapide.
3. Pour 2., le tampon du corps (au plus 4 Ko, jamais journalisé) est conservé
   jusqu'à la fin du corps de la requête, puis vidé ; il l'était avant dès la
   méthode lue. Léger recul de minimisation, borné et assumé.

La sonde PCAP n'a pas été modifiée en 7-bis : PCAP score B = PCAP score A.

| Technique | liste : Zeek B | appel : Zeek B | desync : Zeek B |
|---|---|---|---|
| unicode-method | ✓ | ✓ | ✓ |
| slash-echappe | ✓ | ✓ | ✓ |
| dup-method-key | ✓ | ✓ | ✓ |
| big-body | ✗ | ✗ | ✗ (MCP vu) |
| big-body-params | ✗ | ✗ | ✗ (MCP vu) |
| autres techniques | inchangées (✓) | inchangées (✓) | inchangées (✓) |

### Bilan par sonde (10 évasions applicables, score B)

| Famille | PCAP seule | Zeek seul (A → B) | Union PCAP + Zeek |
|---|---|---|---|
| liste (tools/list) | 9/10 | 5/10 → **8/10** | 10/10 |
| appel (tools/call) | 9/10 | 5/10 → **8/10** | 10/10 |
| desync | 9/10 | 7/10 → **8/10** | 10/10 |

Vérifications : `mcp_methode_dupliquee` vaut vrai sur les deux requêtes à clé
dupliquée et n'apparaît PAS sur le lot ni sur le témoin ; non-régression du
corpus de référence 48/48 (PCAP et Zeek, avec et sans politique) avec les
journaux régénérés par le paquet corrigé (corpus v1.6).

### Ce qui reste, et pourquoi (limites)

- **Zeek, gros corps (big-body, big-body-params)** : NON corrigeable par
  conception. Le paquet ne lit que les `corps_max_octets` premiers octets du
  corps (4096 par défaut) pour borner la mémoire par connexion. Une méthode
  placée plus loin lui échappe. Élargir la fenêtre (`redef`) déplace la borne
  sans la supprimer : l'attaquant bourre jusqu'à la taille maximale acceptée
  par le serveur, qui varie selon les implémentations. Seule une lecture
  complète du corps (sonde PCAP) couvre ce cas.
- **PCAP, gzip-body** : inchangé. Le corps est décodé en UTF-8 avec
  `errors="ignore"` avant le parseur, et les octets compressés sont perdus. Zeek
  le couvre. Notre serveur de lab ne décode d'ailleurs pas un corps gzip
  (aucune réponse) : l'attaque n'aboutit pas contre lui.
- **Argument d'union** : il ne vaut que si les DEUX sondes voient le même trafic.
  En continu (Zeek seul), le gros corps reste un angle mort ; la sonde PCAP le
  comble lors d'une enquête sur capture, pas en temps réel. L'article le dira
  dans ce sens.
- **Débit** : remesuré en M8.1 sur le jeu CTU complet, même protocole que M6.1.
  Le surcoût du paquet corrigé n'est pas mesurable (environ 210 à 220 Mb/s, corrigé à 175 le 2026-12-11, avec
  et sans paquet, étendues qui se chevauchent ; docs/PERFORMANCES.md). Limite
  levée.
- **Un seul serveur** (echo, SDK TypeScript 1.23.0) : les codes de réponse
  dépendent de son implémentation.

## Essais du 2026-12-15 (mission 11) : 20 façons de tromper l'outil

Captures GÉNÉRÉES PAR NOUS. Avant correction (score A, code 36c4000), plusieurs attaques ne laissaient aucune
trace. Après (score B, 2026-12-16), chacune est détectée ou au moins signalée par la sonde PCAP ; un test par
attaque dans tests/test_pentest_logique.py. Principe retenu : quand la sonde ne peut pas lire, elle le DIT.

| Famille | Avant | Après |
|---|---|---|
| Corps en UTF-7 ou UTF-16 (le SDK TypeScript 1.23.0 le décode et l'exécute) | silence | lu, et signalé |
| Appel interdit caché dans un lot | un seul membre jugé | chaque membre jugé (100 au plus, sinon signalé) |
| Deux versions des mêmes octets TCP | une seule lue | jusqu'à trois lectures analysées, et signalées |
| Fausse coupure (RST forgé), puis suite de l'échange | connexion oubliée | suite lue pendant 5 s, et signalée |
| Fausse réponse 401 injectée | accès classé « protégé » | résultat pris par identifiant JSON-RPC |
| Fragments IPv6, fragments perdus | silence | recollés, ou comptés et signalés |
| Sorties en UDP, connexions ouvertes avant la capture | silence | signalées (docs/CONNECTIVITE_SORTANTE.md) |

### Ce qui reste (limites)

- **Zeek avec l'option `-C`** (sommes de contrôle ignorées) : la fausse réponse 401 à somme fausse est crue. En production, retirez `-C` si votre carte ou votre port miroir fournit des sommes justes.
  Sans `-C`, elle est écartée. N'utiliser `-C` que pour une capture faite sur la machine qui émet.
- **Zeek** signale le corps en UTF-7 mais n'en lit pas le contenu ; il ne lit toujours que les 4 096 premiers
  octets du corps.
- **Réponse forgée complète**, avec un identifiant JSON-RPC juste et arrivée avant la vraie : elle est crue.
- **Plus de 16 Mo par sens de connexion**, ou plus de 50 000 connexions à la fois : la suite est comptée comme
  non lue.
