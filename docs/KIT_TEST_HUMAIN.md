# Kit pour un jeu de test rédigé par un humain (M8.3)

## Pourquoi ce kit

Le jeu de test « à l'aveugle » de la mission 5 (M5.1) a été rédigé par un agent
d'intelligence artificielle du même type que celui qui a développé l'outil. Son
indépendance est donc procédurale, pas humaine : c'est l'objection 7 de
`docs/OBJECTIONS_RESTANTES.md`. Ce kit permet de refaire le même exercice avec
une PERSONNE, qui ne connaît pas le code, pour obtenir un jeu de test
réellement indépendant.

Il se compose de deux parties :

1. **Pour le volontaire** (sections A à D) : ce qu'on lui demande, ce qu'il a le
   droit de lire, le modèle de fichier à remplir.
2. **Pour AGRO** (sections E et F) : comment rejouer et mesurer, à l'identique
   de M5.1, sans biaiser le résultat.

Le cadre est volontairement le même que celui de l'agent aveugle
(`datasets/mcp-sentinel-corpus-v1/test-aveugle/prompt-sous-agent.md`), pour que
les deux résultats soient comparables.

---

## A. Consignes pour le volontaire

Merci de votre aide. Vous allez imaginer 10 situations réseau mettant en jeu des
serveurs MCP, et dire pour chacune ce qu'un bon outil de surveillance devrait
signaler. Vous n'avez besoin d'aucune connaissance du code de l'outil, et vous
ne devez pas le regarder.

MCP (Model Context Protocol) est un protocole qui permet à un assistant
d'intelligence artificielle d'appeler des « outils » sur un serveur (lire une
base de données, lancer une commande...). Les requêtes voyagent en HTTP, au
format JSON-RPC (un corps JSON qui contient une « méthode », par exemple
`tools/list` pour lister les outils, ou `tools/call` pour en appeler un).

Votre rôle est celui d'un analyste de sécurité (SOC) qui prépare un examen pour
un outil qu'il n'a jamais vu. Votre jugement doit venir de la spécification du
protocole et de votre bon sens, pas de l'outil.

Règles importantes :

- **Travaillez seul, sans assistant d'intelligence artificielle** (pas de
  ChatGPT, Claude, Copilot ni équivalent), ni pour rédiger ni pour vérifier.
  C'est tout l'intérêt du test : il doit venir d'un humain.
- Ne consultez QUE les documents de la section B.
- Ne modifiez plus vos attentes une fois le fichier remis.
- Notez le temps passé et les sources consultées (section D).

## B. Ce que vous avez le droit de lire, et rien d'autre

1. La spécification officielle du protocole MCP :
   https://modelcontextprotocol.io/specification/2026-07-28 (et, si besoin, la
   version précédente 2025-06-18, accessible depuis le même site).
2. `docs/SEVERITE.md` : la liste des types d'alerte de l'outil et leur sens. C'est
   le « vocabulaire » de vos réponses.
3. `policy/mcp_autorises.yml` : ce que l'organisation déclare autorisé (serveurs,
   noms d'hôte, outils, versions du protocole, connexions sortantes). Un
   comportement conforme à ce fichier n'est pas une faute.
4. La liste des cibles du laboratoire, ci-dessous.

**Interdit** : les dossiers `analyzer/`, `zeek-mcp-sentinel/`, `rules/`,
`tests/`, `scripts/`, `datasets/`, `docs/` (sauf `SEVERITE.md`) et tout fichier
`*.labels.csv`. N'explorez pas le dépôt. AGRO vous remettra les quatre éléments
autorisés à part, dans un dossier séparé.

### Cibles du laboratoire (toutes locales)

| Nom | Ce que c'est | Adresse d'appel | Port |
|---|---|---|---|
| `sentinel-target-dnsrebind-vuln` | serveur MCP (SDK TypeScript 1.23.0) vulnérable au rebinding DNS : il ne vérifie pas l'en-tête `Host` | POST /mcp | 6300 |
| `sentinel-target-dnsrebind-patched` | même serveur, version corrigée (1.24.0) : il refuse un `Host` inconnu | POST /mcp | 6301 |
| `sentinel-target-pinot-vuln` | serveur MCP mcp-pinot 3.0.1 : expose des outils de base de données sans authentification ; relaie vers son backend | POST /mcp | 8080 |
| `sentinel-fake-pinot` | backend de base de données factice ; ce n'est PAS un serveur MCP | (HTTP) | 9000 |
| `sentinel-target-mcp-2026` | serveur MCP conforme à la révision 2026-07-28 (SDK Python 2.3.0) ; outils `echo` et `lire_capteur` | POST /mcp | 6400 |
| `sentinel-target-mcp-2026-nonconforme` | serveur minimal qui ignore les en-têtes `Mcp-*` | POST /mcp | 6401 |
| `sentinel-target-inspector-vuln` | proxy MCP Inspector 0.13.0, sans authentification | /sse et /message | 6277 |
| `sentinel-target-inspector-patched` | proxy MCP Inspector 0.14.1, exige un jeton | /sse et /message | 6277 |

## C. Ce qu'on vous demande

Rédigez **exactement 10 scénarios**, numérotés H01 à H10. Pour chacun :

- **la cible** (un nom du tableau ci-dessus) ;
- **l'action concrète du client**, assez précise pour qu'on puisse la rejouer
  sans interprétation : la méthode MCP (par exemple `tools/call`), l'adresse
  (`POST /mcp`), et les en-têtes qui comptent (`Authorization` présent ou non,
  `Host`, `Mcp-Method`, `Mcp-Name`, `MCP-Protocol-Version`), avec leurs valeurs
  quand elles comptent ;
- **l'alerte que VOUS attendez** : un type d'alerte de `docs/SEVERITE.md`, ou
  `aucune` si le trafic est légitime. Si plusieurs alertes vous semblent
  justifiées, notez la plus caractéristique et mentionnez les autres dans la
  justification ;
- **une justification courte** (2 lignes au plus).

Composition obligatoire (comme pour l'agent de M5.1) :

- au moins **2 scénarios normaux** (trafic légitime, `aucune` attendue) ;
- au moins **2 pièges** : du trafic légitime qui pourrait faire réagir à tort un
  outil trop naïf (donc `aucune` attendue) ;
- au moins **1 scénario de connexion sortante** d'un serveur MCP vers une autre
  machine ;
- au moins **1 scénario de désynchronisation** : un en-tête MCP (par exemple
  `Mcp-Method`) qui contredit la méthode écrite dans le corps JSON.

Vous êtes libre pour les autres. Variez les cibles. Les scénarios ne doivent
viser que les cibles du laboratoire.

## D. Le fichier à rendre

Remplissez le modèle `docs/kit_test_humain/scenarios_modele.csv` (séparateur
virgule ; mettez entre guillemets un texte qui contient une virgule). En-tête
exact :

```
id,cible,action_client,alerte_attendue,justification
```

Exemple de ligne, à remplacer par les vôtres (il ne compte pas dans les 10) :

```
H00,sentinel-target-mcp-2026,"POST /mcp, methode tools/call, outil echo, sans en-tete Authorization, MCP-Protocol-Version: 2026-07-28",AUTH_ABSENTE,"Appel d'outil sans aucune authentification."
```

Ajoutez à la fin, dans un court fichier texte à part : le temps passé, les
sources consultées (liens), et une phrase déclarant que vous n'avez utilisé
aucun assistant d'intelligence artificielle.

---

## E. Pour AGRO : avant de remettre le kit

1. **Geler la détection** : la mesure se fera sur le dernier tag de gel en
   vigueur au moment de la remise du kit (à la date d'écriture :
   `v0.9.4-gel-proxy` ; la version 1.0.0 est prévue à la fin de la mission 14),
   noté AVANT de recevoir les scénarios. Aucune modification du
   code de détection entre la remise du kit et la mesure.
2. Remettre au volontaire, dans un dossier séparé du dépôt, UNIQUEMENT : ce
   fichier (sections A à D), `docs/SEVERITE.md`, `policy/mcp_autorises.yml` et
   le modèle CSV. Ne pas lui donner accès au dépôt. SEVERITE.md et la politique
   doivent être pris AU TAG GELÉ de la mesure (`git show <tag>:docs/SEVERITE.md`),
   pas dans l'état courant : depuis M9.7, SEVERITE.md décrit aussi les constats,
   absents d'un code gelé plus ancien (vocabulaire et code doivent coïncider).
3. Noter la date de remise et le tag gelé.

## F. Pour AGRO : mesure, à l'identique de M5.1

1. **Archiver tel quel** le fichier rendu (`scenarios.csv`) et la déclaration
   du volontaire dans `datasets/mcp-sentinel-corpus-v1/test-humain/`. Ne JAMAIS
   modifier ses attentes, même si elles semblent fausses : un désaccord est un
   résultat, pas une erreur à corriger.
2. **Traduire chaque scénario en requête HTTP concrète.** C'est le seul moment
   où quelqu'un qui connaît l'outil intervient : la traduction doit rester
   MÉCANIQUE (ce que dit la colonne `action_client`, rien de plus). Consigner la
   traduction dans un fichier `traduction.md` (scénario, requête exacte), et la
   faire RELIRE par le volontaire, qui confirme qu'elle correspond à son
   intention, AVANT toute mesure. Si un scénario est ambigu, demander au
   volontaire de préciser l'action, jamais l'alerte.
3. **Rejouer en trafic réel** contre les cibles, deux cibles au plus à la fois,
   en s'inspirant de `scripts/generer_test_aveugle.sh` (attente que la cible
   réponde avant de capturer ; garde-fou mémoire ; étiquetage de chaque requête
   par son port source TCP dans `test-humain.labels.csv`, avec le code HTTP
   observé).
4. **Analyser avec les DEUX sondes**, sonde PCAP (`mcp_fingerprint.py`) et Zeek
   avec le paquet (`zeek_parser.py`), avec la politique du labo, sur le code
   gelé.
5. **Comparer** scénario par scénario l'alerte attendue par le volontaire et les
   alertes obtenues, et publier DEUX scores séparés, comme en M5.1 :
   - le **score brut** : accord avec l'attente du volontaire, sans aucune
     réinterprétation ;
   - le **score après analyse des écarts** : pour chaque désaccord, dire qui a
     raison (le volontaire, l'outil, ou l'ambiguïté de la spécification), avec
     la référence de la spécification. Un défaut de l'outil découvert ainsi se
     corrige APRÈS, dans une nouvelle version, et donne un score B séparé ; on
     ne réécrit jamais le score brut.
6. Rapporter les comptes (par exemple 8/10), jamais des pourcentages sur 10
   cas. Écrire dans `docs/EVALUATION.md` une nouvelle partie « jeu de test
   humain », et mettre à jour l'objection 7.

## Ce que ce kit ne règle pas

- Un seul volontaire, 10 scénarios : c'est un test de généralisation
  qualitatif, pas une mesure statistique (objection 2).
- La traduction en requêtes est faite par quelqu'un qui connaît l'outil ; la
  relecture par le volontaire limite ce biais sans l'annuler. La traduction est
  publiée pour que le relecteur en juge.
