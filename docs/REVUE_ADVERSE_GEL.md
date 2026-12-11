# Revue adverse courte avant le gel (point 9, 2026-12-09)

But : relire chaque affirmation prévue pour l'article (contributions et constats annexes
fixés par le superviseur le 2026-12-08) comme un relecteur hostile. Pour chacune : la
preuve dans le dépôt, l'attaque la plus forte, le verdict, et la formulation qui tient.
Verdicts : **TIENT** (tel quel), **À NUANCER** (vrai seulement avec la précision
indiquée), **À RETIRER**.

## Contributions

### 1. Premier capteur passif open source qui reconnaît MCP sur le fil, deux époques, paquet Zeek vers 175 Mb/s

- Preuves : README, docs/ZEEK.md, docs/PERFORMANCES.md (remesuré le 2026-12-11 :
  environ 175 Mb/s, et non 210 à 220 ; surcoût du paquet non mesurable) ; docs/VEILLE_2026-12.md, docs/COMPLEMENTARITE.md.
- Attaques :
  1. « Premier » : notre veille passe par des moteurs de recherche, elle n'est pas
     exhaustive ; Cloudflare reconnaît aussi MCP sur le trafic qu'il relaie (service
     commercial, non ouvert).
  2. Débit : mesuré en REJOUANT une capture tierce (CTU-Normal-32, en majorité HTTPS)
     sur UNE machine partagée, pas sur une interface en direct ; la sonde PCAP en
     Python est bien plus lente (environ 12 Mb/s).
  3. Le chiffre de 175 Mb/s est celui de Zeek AVEC notre paquet ; le paquet n'en est
     pas la cause : il « ne coûte rien de mesurable », c'est tout ce qui est démontré.
- Verdict : **À NUANCER**.
- Formulation : « to our knowledge, the first open-source passive sensor that
  recognises MCP on the wire [...]; with our package, Zeek processed a replayed
  third-party capture at about 175 Mb/s on a single commodity machine, with no
  measurable overhead from the package. » Citer Cloudflare comme reconnaissance
  commerciale sur passerelle.

### 2. Détection de la désynchronisation en-tête et corps, et conformité

- Preuves : docs/DESYNC.md, docs/CONFORMITE.md, cible `mcp-2026-nonconforme`,
  docs/EVALUATION.md (M3.2, M8.2, M9.0).
- Attaques :
  1. Le serveur qui EXÉCUTE la requête désynchronisée est notre propre cible, écrite
     pour être non conforme ; le SDK officiel Python la refuse (400, -32020).
  2. Aucun serveur tiers réel désynchronisé n'a été observé.
  3. Le journal du proxy nginx s'est laissé tromper par la désynchronisation (M8.2).
- Verdict : **À NUANCER**.
- Formulation : présenter la détection comme la capacité de VOIR une tentative et une
  acceptation, éprouvée sur un serveur non conforme écrit par nous et sur le refus du
  SDK officiel ; la conformité des implémentations tierces mesurées (docs/CONFORMITE.md,
  M9.6) comme un résultat séparé, avec leurs effectifs.

### 3. Modèle par constats et principe en trois cas (zéro alerte OAuth, volumes avant et après)

- Preuves : docs/SEVERITE.md, analyzer/constats.py, docs/EVALUATION.md (M9.7 : non-
  régression 33 signalés, 0 perdu, 6 reclassés ; corpus 74 vers 19, clients réels 30
  vers 5, aveugle 19 vers 10, démo 179 vers 6 ; parcours OAuth).
- Attaques :
  1. « Zéro alerte OAuth » n'est vrai au TOTAL que si le serveur est DÉCLARÉ dans la
     politique ; sans déclaration, le parcours OAuth d'un client officiel laisse deux
     constats (rebinding pris à tort sur un nom court, défaut L08 ; serveur non
     déclaré, voulu). Le zéro tient pour l'AUTHENTIFICATION dans les trois cas.
  2. Moins d'alertes peut vouloir dire des vrais problèmes cachés : la non-régression
     (0 perdu sur 33) est mesurée sur NOS jeux.
  3. Les sévérités sont des choix de conception non validés par des analystes (M13.7).
- Verdict : **À NUANCER**.
- Formulation : « the official OAuth flow produces no authentication finding; it
  produces no finding at all once the server is declared in the policy » ; donner le
  tableau à trois configurations ; dire que la réduction des volumes est mesurée sur
  nos jeux, sans perte d'un vrai problème sur 33.

### 4. Couverture honnête par découverte hybride, et analyse de sensibilité (quand le passif perd)

- Preuves : docs/EXP_EPHEMERITE.md (simulation à graine fixée ; serveur sans trafic :
  passif 0,0 %, actif 61,3 % au pas T ; formules fermées), docs/COUVERTURE.md,
  docs/FUSION.md, accord avec de vrais conteneurs (hybride 5/8 observé, 5/8 recalculé).
- Attaques : 1. résultats issus d'une SIMULATION aux hypothèses fortes (durées de vie
  exponentielles, trafic de Poisson, scanner qui connaît toutes les adresses) ;
  2. validation réelle sur 8 serveurs seulement.
- Verdict : **TIENT**, à condition d'énoncer les hypothèses à côté des chiffres.

## Constats annexes

| Constat | Preuve | Attaque | Verdict |
|---|---|---|---|
| Un proxy qui réécrit le Host neutralise la protection du serveur contre le rebinding | docs/DEPLOIEMENT_PROXY.md, EVALUATION partie 6 et M9.0d (nginx, Envoy, scores A et B) | un seul nginx et un seul Envoy, configurations du labo | **TIENT** (citer les versions) |
| Empoisonnement du registre | docs/REGISTRE_MCP.md (domaines mixtes) ; 1 faux positif sur 4 878 noms tiers (trafic de 2017) | le risque est raisonné et la règle corrigée, l'empoisonnement n'a pas été OBSERVÉ | **À NUANCER** : « exposure to registry poisoning », pas « observed poisoning » |
| Versions annoncées fausses (2 sur 8) | EVALUATION 9B.1 : s20 annonce 1.0.0 pour 1.3.9, s35 0.2.0 pour 0.2.1 | 8 serveurs, écart probablement par négligence, pas par malveillance | **TIENT** : dire « inaccurate », pas « lying » |
| ~~Écart de documentation du SDK TypeScript~~ (RETIRÉ le 2026-12-11 : FAUX, docs/CONFORMITE.md) | docs/SIGNALEMENTS/sdk-typescript-2026-07-28.md (vérifié le 2026-10-31 sur `@modelcontextprotocol/server` 2.4.0) | le fichier dit le signalement NON PUBLIÉ : à publier par AGRO ou à présenter comme « non encore signalé » ; revérifier sur la dernière version avant d'écrire | **À VÉRIFIER** avant rédaction |
| Évasion par imbrication profonde | docs/FUZZING.md : SDK TypeScript 1.23.0 EXÉCUTE tools/list et tools/call imbriqués 20 000 fois ; SDK Python 2.3.0 refuse | une version d'un SDK, dans le labo ; versions récentes non essayées | **À NUANCER** : citer la version ; vérifier une version récente du SDK si le temps le permet |

## Risques transverses

- Fuzzing : campagne complète en cours le 2026-12-09 ; aucun chiffre publié avant la fin.
- CI GitHub : pas encore exécutée sur la mission 10 (branche non poussée) ; règle :
  aucune fusion sans CI verte ; actions v7 vérifiées à ce moment seulement.
- Toutes les limites obligatoires du superviseur doivent figurer dans l'article, dont
  le test à l'aveugle écrit par une IA.

## Bilan

0 affirmation à retirer ; 6 à nuancer ou vérifier ; 4 tiennent telles quelles. Aucune
nuance ne remet en cause une contribution : elles en précisent la portée.
