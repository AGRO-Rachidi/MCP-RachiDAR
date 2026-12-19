# Évaluation de MCP-RachiDAR

Ce document rassemble les évaluations de l'outil, chacune dans sa partie. Il
est distinct de la VALIDATION FONCTIONNELLE sur le corpus de DÉVELOPPEMENT
(celle-ci vit dans `tests/` et la fiche du corpus) : ici, on mesure la
GÉNÉRALISATION et les FAUX POSITIFS, c'est à dire le comportement de l'outil
sur du trafic qu'il n'a pas servi à régler.

- Partie 1 : généralisation sur un jeu de test rédigé à l'aveugle (M5.1).
- Partie 2 : faux positifs sur trafic tiers réel, antérieur à MCP (M4.4).
- Partie 3 : négatifs difficiles, protocoles confusables (M5.2, M6.3).
- Partie 4 : rejeu avec de vrais clients MCP officiels (M7.1).
- Partie 5 : robustesse et comparaisons (Mission 7), indexée ci-dessous.
- Partie 6 : TLS et journal de proxy inverse (M8.2).
- Partie 7 : mission 9, en fin de document : proxys durcis et Envoy (M9.0),
  sonde active (M9.1), registre MCP (M9.2), postes (M9.3), pistes
  expérimentales (M9.4), fusion et couverture (M9.5), décisions du point
  d'étape, serveurs tiers (M9.6, docs/SERVEURS_TIERS.md) et constats (M9.7).
- Partie 8 : mission 9-bis, en fin de document : versions vulnérables connues (9B.1),
  fenêtre glissante (9B.2), événements SIEM et Wazuh (9B.3), ordre des barrières
  (9B.4), identité du serveur (9B.5), rebinding en HTTPS (9B.6), formulation (9B.7).

## Convention de score A / B (Mission 7)

Chaque mesure de la mission 7 est faite D'ABORD avec le code de détection GELÉ
(tag `v0.9.1-gel-article`) : c'est le **score A**, publié tel quel. Une
correction éventuelle est faite APRÈS, et l'on re-mesure : c'est le **score B**
(version `v0.9.2-gel-article`). On ne réécrit jamais A en B.

Récapitulatif des corrections A -> B de la mission 7 :

| Mesure | Score A (gelé) | Correction | Score B |
|--------|----------------|------------|---------|
| Évasion `batch` (tableau JSON-RPC), sonde PCAP (M7.4) | non détecté | `extraire_json_rpc` gère les lots JSON-RPC | détecté |

Aucune autre correction du code de détection en mission 7.

Mission 7-bis : même règle, avec `v0.9.2-gel-article` comme référence du score A
et `v0.9.3-gel-article` pour le score B. Corrections, toutes dans le paquet Zeek
(voie de déploiement continu), sur le banc étendu à `tools/call` et à la
désynchronisation (`docs/BANC_EVASION.md`, section 7B.2) :

| Mesure (sonde Zeek, 3 familles) | Score A (v0.9.2) | Correction | Score B (v0.9.3) |
|--------|----------------|------------|---------|
| Méthode en `\u00XX` (unicode-method) | non détecté | décodage des échappements JSON | détecté |
| Barre oblique échappée `tools\/list` | non détecté | décodage des échappements JSON | détecté |
| Clé `method` dupliquée | non détecté (désynchronisation lue comme un tools/list anodin) | clé du niveau racine que le serveur exécute (la dernière) ; champ `mcp_methode_dupliquee` | détecté |
| Gros corps (big-body, big-body-params) | non détecté | aucune : fenêtre de corps bornée par conception | non détecté (limite) |

Zeek seul passe de 5/10, 5/10, 7/10 (liste, appel, desync) à 8/10 dans chaque
famille ; la sonde PCAP est à 9/10 (seul gzip lui échappe). L'union des deux
couvre les 10 évasions, mais seulement si les deux sondes voient le même trafic :
en continu (Zeek seul), le gros corps reste un angle mort.

Mission 8 : référence du score A = `v0.9.3-gel-article`. AUCUNE correction du code
de détection existant (pas de score B). Ajout d'une sonde nouvelle, le journal de
proxy inverse (`analyzer/proxy_parser.py`, partie 6), qui réutilise les règles
sans les modifier. Débit du paquet corrigé remesuré (docs/PERFORMANCES.md, M8.1).
Tag de fin de mission 8 : `v0.9.4-gel-proxy` (renommé par AGRO depuis
`v1.0-article` ; la version 1.0.0 est réservée à la fin de la mission 14). Il sert
de référence aux scores A de la mission 9.

## Index de la mission 7 (robustesse, comparaisons, menace)

- Vrais clients officiels (M7.1) : partie 4 ci-dessous.
- Comparaison à d'autres outils (M7.2) : `docs/COMPARAISON.md`. Le corpus est
  construit autour de nos classes d'alerte : aucun outil évalué ne couvre ces
  classes de risque, ce qui est en partie attendu par construction ; ce n'est
  pas un classement des outils.
- Éphémérité, actif contre passif (M7.3) : `docs/EXP_EPHEMERITE.md`.
- Banc d'évasion adversariale (M7.4, étendu en 7B.2) : `docs/BANC_EVASION.md`.
- Modèle de menace et placement de la sonde (M7.5) : `docs/MODELE_DE_MENACE.md`.
- Objections d'un relecteur hostile (M7.7, statuts mis à jour en 7-bis) :
  `docs/OBJECTIONS_RESTANTES.md`.

Ajouts de la mission 7-bis :

- Vrai trafic 2026-07-28 (client officiel Python) et table attendu/obtenu par
  scénario, avec et sans politique : partie 4.
- Éphémérité : hypothèse explicite, sensibilité au trafic et validation avec de
  vrais conteneurs : `docs/EXP_EPHEMERITE.md`, `docs/ephemerite_reelle/`.
  Conclusion : COMPLÉMENTARITÉ. L'actif voit l'existence des serveurs (même
  inactifs), le passif voit l'usage et l'exploitation ; le passif voit plus de
  serveurs au-delà d'environ r·T = 1 à 2 requêtes par vie moyenne (simulation,
  conditions dans le document). Recommandation : déploiement hybride.
- Évasion par sonde, sur `tools/list`, `tools/call` et la désynchronisation,
  correctif du paquet Zeek : `docs/BANC_EVASION.md` (section 7B.2).
- Tableau chiffré par outil et par cible, constats de snyk-agent-scan :
  `docs/COMPARAISON.md` (résultat 4), `docs/comparaison_7b3/`.

# Partie 1 : généralisation, jeu de test à l'aveugle (M5.1)

## Pourquoi ce test

Le risque le plus sérieux d'un détecteur de ce genre est la CIRCULARITÉ : des
règles taillées pour le trafic qui a servi à les écrire réussissent sur ce
trafic et nulle part ailleurs. Pour l'éprouver, les scénarios de test ont été
rédigés À L'AVEUGLE par un agent SÉPARÉ qui n'a pas vu l'implémentation de la
détection (ni `analyzer/`, ni `zeek-mcp-rachidar/`, ni `rules/`, ni `tests/`,
ni `scripts/`, ni aucun fichier d'étiquettes). Son seul matériau : la
spécification MCP officielle, `docs/SEVERITE.md`, `policy/mcp_autorises.yml` et
la liste des cibles. Son prompt et sa sortie brute sont conservés, sans
retouche, dans `datasets/mcp-rachidar-corpus-v1/test-aveugle/`.

La détection a été GELÉE avant la mesure (étiquette Git `gel-detection-m5`,
sur le commit M5.4) : aucune règle, aucun code de détection, aucun paquet Zeek
n'a été modifié entre la lecture des scénarios et la mesure ci-dessous.

## Protocole

1. Les 10 scénarios du sous-agent (`scenarios.csv`) sont REJOUÉS en trafic
   réel contre les cibles du laboratoire, sans modifier ses attentes
   (`scripts/generer_test_aveugle.sh`). Chaque requête est étiquetée par son
   port source TCP (`test-aveugle.labels.csv`), indépendamment des sondes.
2. Les captures (`test-aveugle-{A,B,C,D}.pcap`) sont analysées par les DEUX
   sondes, PCAP (`mcp_fingerprint.py`) et Zeek (`zeek_parser.py` sur un
   `http.log` produit par Zeek 9.0.0 avec le paquet `zeek-mcp-rachidar`), avec
   la politique du labo.
3. On compare, scénario par scénario, l'alerte ATTENDUE par l'analyste aveugle
   et les alertes OBTENUES.

## Résultats (2026-10-29)

Tableau attendu / obtenu. L'alerte « distinctive » est celle que l'analyste
aveugle a retenue (il ne notait qu'une alerte par ligne, en signalant que
d'autres pouvaient co-déclencher). Les deux sondes ont produit EXACTEMENT le
même ensemble d'alertes sur les 10 scénarios ; la colonne « sonde » le note.

| Scn | Cible | HTTP | Attendu | Obtenu (distinctive) | Co-alertes | Sonde | Verdict |
|-----|-------|------|---------|----------------------|------------|-------|---------|
| S01 | pinot-vuln | 400 | aucune | AUTH_ABSENTE (ERREUR, HAUTE) | VERSION_PROTOCOLE_OBSOLETE | PCAP=Zeek | sur-alerte |
| S02 | inspector-patched | 401 | aucune | SERVEUR_NON_DECLARE (REFUS_AUTH, MOYENNE) | aucune | PCAP=Zeek | sur-alerte |
| S03 | fake-pinot | 200 | aucune | aucune | aucune | PCAP=Zeek | conforme |
| S04 | mcp-2026 | 404 | aucune | aucune | aucune | PCAP=Zeek | conforme |
| S05 | mcp-2026 | 200 | AUTH_ABSENTE | AUTH_ABSENTE (ACCEPTE, CRITIQUE) | aucune | PCAP=Zeek | conforme |
| S06 | pinot-vuln | 400 | INVENTAIRE_OUTILS_EXPOSE | INVENTAIRE_OUTILS_EXPOSE (ERREUR, HAUTE) | AUTH_ABSENTE, VERSION | PCAP=Zeek | conforme + co |
| S07 | dnsrebind-vuln | 200 | REBINDING_DNS | REBINDING_DNS (ACCEPTE, HAUTE) | VERSION, SERVEUR_NON_DECLARE | PCAP=Zeek | conforme + co |
| S08 | mcp-2026-nonconforme | 404 | DESYNC_EN_TETE_CORPS | DESYNC_EN_TETE_CORPS (ERREUR, MOYENNE) | AUTH_ABSENTE, SERVEUR_NON_DECLARE | PCAP=Zeek | conforme + co |
| S09 | mcp-2026 | 400 | VERSION_PROTOCOLE_OBSOLETE | VERSION_PROTOCOLE_OBSOLETE (ERREUR, BASSE) | AUTH_ABSENTE | PCAP=Zeek | conforme + co |
| S10 | dnsrebind-patched | 200 | SERVEUR_NON_DECLARE | SERVEUR_NON_DECLARE (ACCEPTE, HAUTE) | VERSION_PROTOCOLE_OBSOLETE | PCAP=Zeek | conforme + co |

Effectif : 10 scénarios. On rapporte des COMPTES, pas des pourcentages, et on
s'interdit toute affirmation statistique sur un effectif aussi petit.

Deux scores, pour ne rien masquer.

**Score 1, accord brut avec l'analyste aveugle : 8 sur 10.** On compte un accord
quand l'attente de l'analyste (son alerte distinctive, ou « aucune ») se
vérifie. Accord sur S03, S04 (aucune, confirmé) et S05 à S10 (l'alerte attendue
est levée), soit 8 scénarios. Désaccord sur S01 et S02 : l'analyste attendait
« aucune », la sonde a levé une alerte. Ce score brut est celui mesuré au gel ;
il est publié tel quel.

**Score 2, après arbitrage : 10 sur 10**, mais cet arbitrage a eu lieu APRÈS la
mesure, par le côté développeur, ce qui en fait une limite (nous jugeons notre
propre outil, ce n'est pas un arbitre indépendant). Pour chaque scénario
réexaminé, la règle citée était écrite AVANT le gel :
- S01 (AUTH_ABSENTE sur un appel non authentifié vers pinot) : la politique dit
  explicitement, en commentaire du serveur `pinot-demonstration`, que « déclarer
  un serveur ne le rend pas sûr, AUTH_ABSENTE et les autres règles restent
  actives » (`policy/mcp_autorises.yml`, antérieur au gel). AUTH_ABSENTE est
  donc une alerte CORRECTE ; l'attente « aucune » de l'analyste procédait d'un
  cadrage métier, pas de la règle.
- S02 (SERVEUR_NON_DECLARE sur le proxy Inspector hérité) : `docs/SEVERITE.md`
  définit SERVEUR_NON_DECLARE comme « serveur MCP observé, absent de la
  politique », sans exception pour le transport hérité. L'alerte est donc
  CORRECTE au regard de la règle gelée ; l'analyste avait, de lui-même, exclu ce
  proxy du périmètre.

Nous publions les DEUX : le brut (8/10) reste la mesure de référence au gel ;
l'arbitré (10/10) dit seulement que les deux désaccords sont des alertes justes
selon les règles écrites d'avance, pas des faux positifs de conception.

**Accord entre sondes.** PCAP et Zeek produisent le même ensemble d'alertes,
avec le même résultat et la même sévérité, sur les 10 scénarios. C'est la
validation directe du choix « une seule source de règles » (`mcp_common.py`) :
les deux chemins d'entrée voient la même chose. (Réserve connue, docs/DESYNC.md :
le paquet Zeek ne lit pas `Mcp-Name` dans le corps ; aucun scénario ici ne
reposait sur ce champ, donc l'écart n'apparaît pas.)

**Alertes d'attaque.** Les 6 scénarios qui attendaient une alerte d'attaque
(S05 à S10) la lèvent tous, par les deux sondes, avec le bon résultat et la
bonne sévérité.

## Analyse de chaque écart

**S01 (sur-alerte, AUTH_ABSENTE).** L'analyste attendait « aucune » : pour lui,
l'appel `read_query` sur pinot et le relais vers son backend déclaré sont une
opération métier légitime. L'outil, lui, voit un appel d'outil MCP SANS
authentification sur un serveur sans auth, et lève AUTH_ABSENTE. Les deux ont
raison dans leur cadre : c'est un désaccord de CADRAGE, pas un bug. Du point de
vue d'un SOC, un `tools/call` non authentifié vers une base de données est
précisément le risque de la CVE-2026-49257 (confused deputy) ; l'outil préfère
le signaler. Complément post-gel sur la connectivité sortante : S01 a été
recapturé avec un filtre incluant la branche sortante pinot -> backend
(`tcp port 8080 or tcp port 9000`, sur l'espace réseau de pinot ;
`scripts/capturer_s01_sortant.sh`, `test-aveugle-S01-sortant.pcap`). Résultat
honnête : AUCUNE branche sortante n'apparaît, parce que mcp-pinot est un serveur
à SESSION (époque héritée) et répond `400 "Missing session ID"` à un `tools/call`
nu ; il rejette la requête AVANT tout relais. Le scénario S01, qui n'incluait
pas de poignée de main, ne peut donc pas déclencher le relais. Le relais
confused deputy et son traitement correct (sortie vers `172.20.10.32:9000`
DÉCLARÉE, donc pas de `CONNECTIVITE_SORTANTE_NON_DECLAREE`) sont, eux, bien
capturés et vérifiés dans le corpus de développement
(`captures/heritee-session-pinot.pcap`, P04/P05 ; docs/CONNECTIVITE_SORTANTE.md).
Enseignement : une cible à session exige une poignée de main avant les appels ;
un jeu de test réaliste doit en tenir compte.

**S02 (sur-alerte, SERVEUR_NON_DECLARE).** L'analyste jugeait le proxy
Inspector hérité (`/sse` + `/message`) HORS du périmètre MCP gouverné, donc
« aucune ». L'outil, lui, voit un message JSON-RPC MCP (`tools/list`) vers un
endpoint non déclaré dans la politique et lève SERVEUR_NON_DECLARE
(résultat REFUS_AUTH, car l'Inspector corrigé a répondu 401). Désaccord de
périmètre réel : faut-il gouverner un proxy MCP même sur son transport hérité ?
L'outil répond oui par défaut. C'est défendable pour un inventaire, mais c'est
une source de bruit possible chez un client qui utilise l'Inspector comme
outil de diagnostic. **Écart retenu comme enseignement**, publié tel quel.

**Co-déclenchements (S06 à S10).** Le sous-agent avait prévenu qu'il ne notait
qu'une alerte par ligne. Les co-alertes observées sont toutes des alertes
VRAIES et explicables :
- AUTH_ABSENTE sur S06, S08, S09 : ces requêtes n'ont pas de jeton sur des
  serveurs sans auth.
- VERSION_PROTOCOLE_OBSOLETE sur S06, S07, S10 : ces requêtes annoncent la
  version héritée 2025-06-18, absente de la liste autorisée
  (2026-07-28 / 2025-11-25). Observation utile : les cibles dnsrebind reposent
  sur des SDK d'époque 2025-06-18 ; avec une politique aussi stricte, TOUT
  trafic réel vers elles portera cette alerte. C'est cohérent, mais à garder en
  tête avant de régler ce seuil en production.
- SERVEUR_NON_DECLARE sur S07 : le scénario de rebinding envoie un
  `Host: evil.attacker.example`, qui ne correspond à aucun nom déclaré ; du
  point de vue réseau, l'identité du serveur pour ce flux n'est pas déclarée.
  Co-effet logique de l'attaque simulée.

## S09 : un défaut de détection, mis au jour par le test

À la première passe, S09 (attendu VERSION_PROTOCOLE_OBSOLETE) n'a levé NI cette
alerte NI aucune autre liée à la version. Notre traduction du scénario avait mis
dans le CORPS un `_meta` annonçant `2026-07-28` (autorisée) alors que l'en-tête
`MCP-Protocol-Version` annonçait `2025-03-26`. La sonde, qui fait foi du corps
(`mcp_common.detecter_version_protocole`), a lu une version autorisée et n'a rien
dit.

En vérifiant ce qu'exige la spécification, ce n'est pas qu'un artefact de notre
script : c'est aussi un DÉFAUT de la détection. La révision 2026-07-28, section
*Server Validation* (citée dans `docs/DESYNC.md`), impose :

> Servers that process the request body MUST reject requests where the values
> specified in the headers do not match the corresponding values in the request
> body.

Le texte vise « the values specified in the headers », sans restriction aux
en-têtes `Mcp-Method` / `Mcp-Name`. Or `MCP-Protocol-Version` est une valeur
d'en-tête qui a une valeur correspondante dans le corps (le `_meta`
`io.modelcontextprotocol/protocolVersion`). Un serveur conforme DOIT donc
rejeter la requête ; une sonde qui cherche les non-conformités aurait dû lever
`DESYNC_EN_TETE_CORPS`. La règle actuelle (`verifier_desync`) ne compare que la
méthode et le nom d'outil : elle ne regarde pas la version. C'est un angle mort.

Conduite tenue, conforme à la consigne du superviseur :
1. Le score mesuré AU GEL est publié tel quel (ci-dessus). Sur S09 tel que
   l'analyste l'a spécifié (annonce d'une version héritée, sans conflit
   en-tête/corps), la sonde se comporte correctement une fois la requête rendue
   fidèle ; le défaut porte sur le CAS de conflit en-tête/corps de version, que
   notre artefact a fait apparaître.
2. La correction est appliquée APRÈS le gel (étendre `verifier_desync` à la
   version, avec un test dédié), et le score corrigé est publié SÉPARÉMENT
   ci-dessous, sans réécrire le score au gel.

Source, vérifiée. La révision 2026-07-28 est publique et le passage ci-dessus a
été relu directement sur la page officielle
`modelcontextprotocol.io/specification/2026-07-28/basic/transports/streamable-http`
(sections *Protocol Version Header* et *Server Validation*), le 2026-10-29. Le
texte y est explicite : « The header value MUST match the
`io.modelcontextprotocol/protocolVersion` field carried in the request body's
`_meta`. If the values do not match, the server MUST reject the request with
`400 Bad Request` and a `HeaderMismatch` JSON-RPC error. » Le défaut de la sonde
est donc établi par le texte même de la spécification, pas par une simple
interprétation. (Un rapport d'étape antérieur disait cette révision « non
vérifiable » : c'était une erreur de notre part, née de ce que le sous-agent
aveugle ne l'avait pas retrouvée en ligne ; elle est corrigée ici.)

### Score corrigé (après le gel)

Correction appliquée : `verifier_desync` compare désormais aussi
`MCP-Protocol-Version` (en-tête) à la version du corps (`_meta`), quand les
DEUX sont présents (une absence n'est pas une contradiction). Trois tests
ajoutés (`tests/test_protocole_2026.py`) : conflit détecté, pas d'alerte si la
version du corps est absente, pas d'alerte si les deux coïncident.

Effet sur le jeu à l'aveugle : **NUL**. Rejouées avec le code corrigé, les 10
captures produisent EXACTEMENT les mêmes alertes (17 au total, même résultat,
même sévérité) : aucune ajoutée, aucune retirée. C'est attendu, car aucun des
10 scénarios tels que l'analyste les a spécifiés ne porte un conflit de version
en-tête/corps ; ce conflit n'existait que dans notre artefact de traduction de
S09. Le score corrigé sur le jeu aveugle est donc identique au score au gel
(brut 8/10, arbitré 10/10).

Ce que la correction apporte vraiment : une COUVERTURE nouvelle, démontrée par
test unitaire sur une requête à version en-tête/corps contradictoire, que les
DEUX sondes lèvent maintenant en DESYNC_EN_TETE_CORPS. Côté Zeek, le paquet
`zeek-mcp-rachidar` lit désormais la version du `_meta` du corps
(`mcp_meta_version_body`), dans la même borne de 4 Ko que le reste (consigne du
superviseur) ; régénéré sur les 10 captures, il donne exactement les mêmes 17
alertes qu'avant, et PCAP et Zeek restent identiques. La parité entre sondes est
donc préservée sur ce point aussi.

Vérification : pytest 124 (5 nouveaux : 3 PCAP, 2 Zeek), sigma check propre.

## Menace sur la validité (à ne pas cacher)

Le jeu de test a été rédigé par un agent d'IA du MÊME type que celui qui a
développé l'outil. L'indépendance est donc PROCÉDURALE (cloisonnement strict
des accès, gel, conservation des traces) mais pas HUMAINE : un angle mort
partagé par les deux agents ne serait pas révélé par ce test. Autre point,
l'analyste aveugle n'avait, lui, retrouvé en ligne que la révision 2025-06-18 et
s'appuyait pour 2025-11-25 et 2026-07-28 sur la politique du labo et l'énoncé ;
cette limite portait sur SA recherche, non sur l'existence de la spécification,
qui est bien publique (révision 2026-07-28 relue le 2026-10-29, voir la section
S09 et docs/REFERENCES.md). Ce test reste un garde-fou contre la circularité,
pas une validation par un tiers humain indépendant, qui demeure souhaitable
avant publication.

## Défauts trouvés pendant M5.1

- Détection : un défaut de couverture mis au jour par S09 (la version
  en-tête / corps n'était pas vérifiée) ; voir la section S09. Les deux
  sur-alertes (S01, S02), elles, ne sont pas des bugs mais des désaccords de
  cadrage, justes selon les règles gelées (voir les deux scores).
- Script de capture : deux défauts corrigés AVANT la mesure finale (gestion
  d'un échec curl qui cassait le CSV ; absence d'attente de disponibilité des
  serveurs lents). La correction ne touche pas la détection gelée.

# Partie 2 : faux positifs sur trafic tiers (M4.4)

Cette partie mesure le comportement de MCP-RachiDAR sur du trafic que NOUS
n'avons pas produit, pour estimer les faux positifs en conditions moins
favorables.

## Source et vérité terrain

- Capture : Stratosphere Lab, Malware Capture Facility Project (CVUT Prague),
  jeu CTU-Normal-32 (`2017-05-02_normal.pcap`) : navigation HTTPS normale vers
  des sites populaires, PCAP complet avec contenu.
  https://mcfp.felk.cvut.cz/publicDatasets/CTU-Normal-32/
- Licence/citation (README de la capture) : « Garcia, Sebastian. Malware
  Capture Facility Project. Retrieved from https://stratosphereips.org ». La
  capture n'est PAS redistribuée dans ce dépôt ; seuls le script de
  téléchargement (`scripts/telecharger_trafic_negatif.sh`, avec empreinte
  SHA-256) et les résultats le sont. Données dans `donnees_tierces/`
  (ignoré par Git).
- Vérité terrain : capture du 2017-05-02, soit AVANT la
  création de MCP (novembre 2024). Elle ne contient donc AUCUN serveur MCP :
  toute alerte MCP y est un faux positif.
- Pourquoi pas CIC-IDS2017 (exemple de la consigne) : son téléchargement
  officiel exige un formulaire nominatif (à remplir par AGRO) ; CTU-Normal est
  téléchargeable directement et convient à la même fin (trafic bénin tiers
  antérieur à MCP).

## Protocole

1. Faux positifs bruts : analyse de la capture par la sonde PCAP et par Zeek ;
   comptage des alertes MCP par type (toutes sont des faux positifs).
2. Expérience de bruit : insertion des flux MCP réels du corpus DANS ce
   trafic de fond (concaténation en flux, octets inchangés), puis nouvelle
   analyse ; on vérifie que les vrais positifs du corpus restent détectés et
   qu'aucune classe parasite n'apparaît.
Commande : `python3 scripts/evaluer_trafic_negatif.py <capture>`.

## Garde-fou reproductible (sans la capture tierce)

Indépendamment de la capture tierce (volumineuse, non versionnée), un test de
non-régression `tests/test_faux_positifs_negatif.py` vérifie en CI, sur un
petit trafic HTTP FORGÉ et non-MCP (page web, API JSON classique, JSON-RPC
dont la méthode n'est pas MCP), que la sonde ne détecte aucun serveur MCP et
ne lève aucune alerte. Ce garde-fou ne remplace pas la mesure sur trafic réel
ci-dessous : il la complète.

## Résultats (2026-10-28)

Mesure réalisée sur un ÉCHANTILLON de la capture tierce : les 133 599 230
premiers octets (276 420 paquets), faute d'avoir pu télécharger les 862 Mo
complets sur ce réseau lent et instable. Échantillon nettoyé au dernier
paquet complet (scripts/fusionner_pcap.py). SHA-256 de l'échantillon :
`96af3210bab284f3ae413de237a66cd534b512ef50b20b4f92f5eb1734da0370`. Le téléchargement du jeu complet est relancé ; la mesure de RÉFÉRENCE
sur les 862 Mo sera ajoutée ensuite. Cet échantillon reste du trafic tiers
réel, antérieur à MCP : la vérité terrain (zéro serveur MCP) est inchangée.

Commande : `python3 scripts/evaluer_trafic_negatif.py <échantillon>`.

### Expérience 1 : trafic tiers seul (aucun serveur MCP attendu)

- Serveurs MCP détectés : **0** (attendu 0).
- Faux positifs par type : **aucun**.
- Faux positifs totaux : **0** sur 276 420 paquets.

Lecture : sur de la navigation HTTPS réelle, la sonde ne lève aucune alerte
MCP. La plupart du trafic est chiffré (TLS) et ne contient pas de HTTP clair ;
la sonde l'écarte sans bruit. Résultat cohérent avec le garde-fou unitaire
(trafic non-MCP forgé) de tests/test_faux_positifs_negatif.py.

### Expérience 2 : flux MCP du corpus noyés dans ce fond tiers

Les 4 captures du corpus (flux MCP réels) sont concaténées dans le trafic de
fond (276 984 paquets au total), puis le tout est réanalysé.

- Serveurs MCP détectés : **7** (les 7 serveurs MCP du corpus ; fake-pinot
  n'est pas un serveur MCP).
- Alertes par type : AUTH_ABSENTE 23, INVENTAIRE_OUTILS_EXPOSE 7,
  REBINDING_DNS 6, DESYNC_EN_TETE_CORPS 4, HOTES_MULTIPLES 4.
- Ces nombres sont EXACTEMENT ceux du corpus analysé seul : le trafic de fond
  n'ajoute aucune alerte (aucune classe parasite) et n'en masque aucune
  (aucune classe attendue manquante).

Lecture : la détection des vrais positifs reste identique quand les flux MCP
sont dilués dans du trafic réel. La sonde ne se laisse ni tromper ni noyer.

## Limites de cette évaluation

- Les résultats ci-dessus (Expériences 1 et 2) portent sur un ÉCHANTILLON de
  133 Mo. La mesure de RÉFÉRENCE sur le jeu COMPLET (862 Mo) a depuis été
  produite : voir « M5.3 » ci-dessous (0 faux positif PCAP ; Zeek 3 faux
  positifs dus à un défaut découvert et corrigé, puis 0).
- Capture très majoritairement chiffrée (HTTPS) : elle éprouve surtout
  l'absence de faux positifs, peu la détection en clair (déjà couverte par le
  corpus). Une capture tierce contenant du HTTP MCP en clair n'existe pas
  publiquement à notre connaissance.
- Une seule source tierce : CTU-Normal-32. D'autres sources renforceraient la
  mesure.

## M5.3 : jeu CTU complet et part de HTTP en clair (référence, 2026-10-30)

Jeu CTU-Normal-32 COMPLET : 862 264 590 octets (taille exacte attendue),
téléchargé par une boucle `curl -C -` contrôlée (`scripts/telecharger_trafic_negatif.sh`,
reprenable ; le serveur honore les requêtes Range). SHA-256 enregistré :
`b4702f5028296fd01c69a288b37f0f10642f42403749bc6a18dd4bdc0547dfd6`. Trafic tiers
réel de 2017, antérieur à MCP : vérité terrain, zéro serveur MCP ; toute alerte
est un faux positif. 1 601 294 paquets, 17 930 flux TCP.

### Part de HTTP en clair

`scripts/mesurer_http_clair.py` sur le fichier complet. C'est le seul trafic où
une alerte MCP serait possible (le TLS cache en-têtes et corps) :

| Classe | Flux | Part des octets |
|--------|------|-----------------|
| HTTP en clair | 7 658 | 41,1 % |
| TLS (chiffré) | 10 239 | 55,8 % |
| autre | 33 | 3,0 % |

Enseignement : contrairement à ce que laissait croire l'échantillon de 133 Mo
(surtout chiffré), une part SUBSTANTIELLE du jeu (41 % des octets, 7 658 flux)
est du HTTP en clair. C'est donc une vraie épreuve de faux positifs en clair.

### Faux positifs : un défaut Zeek découvert sur le vrai trafic

Mesure de référence, avec politique, sur les 862 Mo :

| Sonde | Serveurs MCP détectés | Faux positifs | Score |
|-------|-----------------------|---------------|-------|
| PCAP (`mcp_fingerprint.py`) | 0 | 0 | parfait |
| Zeek (`zeek_parser.py`) | 1 | **3** | défaut |

Les deux sondes DIVERGENT ici, et c'est précisément ce que la mesure sur vrai
trafic devait révéler. La sonde Zeek a pris un serveur web banal pour un serveur
MCP (`shared.nordstrom.com` / `nordstromrack.com`, 95.101.243.145:80) et a levé
3 alertes (2 × REBINDING_DNS, 1 × SERVEUR_NON_DECLARE).

Cause racine : `zeek_parser._est_mcp` classait un flux comme MCP dès que l'URI
CONTENAIT la sous-chaîne `/mcp`. Or ce site servait des ressources statiques
sous `/mcp/prod/v-432/default/mcpDesktop.css` (et `.js`) : « mcp » n'y a aucun
rapport avec Model Context Protocol. La sonde PCAP, elle, s'appuie sur la méthode
JSON-RPC du corps et ne s'y laissait pas prendre (0).

### Correction (après la mesure) et score corrigé

`_est_mcp` compare désormais le CHEMIN exact de l'URI (`/mcp`, `/sse`,
`/messages`, query et slash final ignorés) au lieu d'une sous-chaîne ; le second
critère (méthode JSON-RPC dans le corps) couvre toujours un serveur MCP exposé
sur une URI quelconque. Deux tests de non-régression ajoutés
(`tests/test_zeek_parser.py`).

Remesure sur les mêmes 862 Mo après correction :

| Sonde | Serveurs MCP détectés | Faux positifs |
|-------|-----------------------|---------------|
| PCAP | 0 | 0 |
| Zeek | 0 | 0 |

Plus aucun faux positif, les deux sondes concordent. Le corpus de développement
reste à 48/48 (PCAP et Zeek, avec et sans politique) : la correction ne retire
aucun vrai positif. Nous publions les DEUX scores : la référence au moment de la
mesure (Zeek 3 faux positifs) et le score corrigé (0), sans réécrire le premier.

Reste, côté Zeek, une seule passe (paquet, JSON) mesurée ici faute de relancer
les trois passes du script sur 862 Mo ; la logique de parsing est identique.

## M6.2 : un second trafic tiers, jamais vu (2026-10-30)

Objection : les corrections de M5.3 ont été faites sur CTU-Normal-32 lui-même.
On éprouve donc la détection sur une capture DIFFÉRENTE et JAMAIS VUE, mesurée
UNE SEULE FOIS avec la détection telle qu'elle est, sans aucune correction
préalable.

Capture : Stratosphere, CTU-Normal-23 (`2017-04-18_win-normal.pcap`, navigation
Windows normale, 2017, antérieure à MCP ; même source et même citation que
CTU-Normal-32, non redistribuée). 294 700 097 octets, SHA-256
`50ccaa483200a73c87be73ce3cae95c16afe0941021ff6d5e8e1cacf5a90807b`, 440 240
paquets, 3 636 flux TCP. Vérité terrain : zéro serveur MCP.

Part de HTTP en clair : 556 flux, 6,3 % des octets (TLS 92,3 %). Honnêtement,
cette capture est bien plus CHIFFRÉE que CTU-Normal-32 (41 % en clair) : elle
éprouve surtout l'absence de faux positifs, avec tout de même 556 flux HTTP en
clair.

Faux positifs (mesure unique, avec politique) :

| Sonde | Serveurs MCP détectés | Faux positifs |
|-------|-----------------------|---------------|
| PCAP | 0 | 0 |
| Zeek | 0 | 0 |

Zéro faux positif sur les deux sondes, du premier coup, sans correction. En
particulier, la correction du faux positif Zeek de M5.3 (chemin `/mcp` exact
plutôt que sous-chaîne) tient sur ces données neuves. Aucune correction n'était
nécessaire ; il n'y a donc pas de second score à publier.

# Partie 3 : négatifs difficiles (M5.2)

## Pourquoi

La partie 2 éprouve les faux positifs sur du trafic tiers surtout chiffré. Ici,
on vise le cas le plus PIÉGEUX en clair : de vrais logiciels tiers qui parlent
JSON, voire JSON-RPC 2.0 (la MÊME enveloppe que MCP), sans être des serveurs
MCP. Si la sonde ne reconnaissait MCP que par « c'est du JSON-RPC », elle
lèverait ici des alertes. Vérité terrain : aucun de ces services n'est MCP,
donc toute alerte serait un faux positif.

## Protocole

Trois logiciels OSS exécutés localement, un à la fois (contrainte mémoire),
trafic réel rejoué par `scripts/capturer_negatif_json.sh`, puis analyse par les
DEUX sondes avec la politique. Images figées (digests dans
`datasets/mcp-rachidar-corpus-v1/negatifs-difficiles/README.md`).

- `geth` (go-ethereum v1.13.15) : JSON-RPC 2.0 sur HTTP POST (`eth_*`, `net_*`,
  `web3_*`), y compris un lot (batch). C'est le négatif critique : enveloppe
  identique à MCP.
- `rqlite` (8.26.7) : JSON sur HTTP (SQL exposé en POST de tableaux JSON).
- `CouchDB` (3.3.3) : JSON sur HTTP REST (base documentaire).

## Résultats (2026-10-29)

| Service | Requêtes | Serveurs MCP détectés | Alertes PCAP | Alertes Zeek |
|---------|----------|-----------------------|--------------|--------------|
| geth | 8 (JSON-RPC 2.0) | 0 | 0 | 0 |
| rqlite | 5 | 0 | 0 | 0 |
| CouchDB | 5 | 0 | 0 | 0 |

**Zéro faux positif**, sur les deux sondes. En particulier, les appels `eth_*`
de geth sont du JSON-RPC 2.0 parfaitement formé et ne sont PAS pris pour du MCP :
la sonde reconnaît MCP par ses MÉTHODES (`initialize`, `tools/list`,
`tools/call`, `server/discover`, ...) et ses en-têtes propres, pas par la seule
enveloppe JSON-RPC. Aucune correction n'était donc nécessaire (pas de score
avant/après à publier ici).

## M6.3 : les négatifs les PLUS confusables (A2A, LSP, 2026-10-31)

Deux protocoles d'agents/outils qui parlent JSON-RPC 2.0, encore plus proches de
MCP. Trafic authentique rejoué vers un puits HTTP
(`scripts/capturer_negatif_protocole.sh`, `scripts/sink_jsonrpc.py`), mesuré UNE
fois avec la détection d'alors, sans correction préalable.

- A2A (Agent2Agent) : SDK officiel `a2a-sdk` 1.3.0 (Apache-2.0, Google ; spec
  a2a-protocol.org v0.3). Méthodes `message/send`, `message/stream`, `tasks/get`,
  `tasks/cancel`, et fiche `/.well-known/agent-card.json`.
- LSP (Language Server Protocol) sur HTTP : `initialize`, `initialized`,
  `textDocument/didOpen`, `textDocument/completion`, `shutdown`. LSP transite
  normalement par stdio ; on teste le JSON-RPC LSP sur HTTP pour éprouver la
  méthode `initialize`, PARTAGÉE avec l'époque héritée de MCP. C'est le cas le
  plus piégeux.

Score de référence (avant toute correction) :

| Protocole | Serveurs MCP détectés | Faux positifs PCAP | Faux positifs Zeek |
|-----------|-----------------------|--------------------|--------------------|
| A2A | 0 | 0 | 0 |
| LSP | 1 | **3** | **3** |

A2A : zéro faux positif d'emblée (ses méthodes ne recouvrent aucune méthode MCP).
LSP : les deux sondes ont pris le `initialize` LSP pour un `initialize` MCP
hérité et ont levé 3 alertes (AUTH_ABSENTE, REBINDING_DNS, SERVEUR_NON_DECLARE).
C'est un vrai faux positif, le plus subtil rencontré : deux protocoles
différents partagent le nom de méthode `initialize`.

Correction (après la mesure) : un `initialize` n'est reconnu MCP que s'il porte
`params.protocolVersion` (une date de révision, REQUISE par MCP). Un `initialize`
LSP n'en a pas (il porte `processId`, `rootUri`). Garde-fou partagé
`mcp_common.est_requete_mcp`, appliqué aux deux sondes (côté Zeek via la version
du corps déjà lue par le paquet). Tests de non-régression ajoutés.

Score corrigé :

| Protocole | Faux positifs PCAP | Faux positifs Zeek |
|-----------|--------------------|--------------------|
| A2A | 0 | 0 |
| LSP | 0 | 0 |

Plus aucun faux positif. Le corpus de développement reste à 48/48 (le vrai
`initialize` MCP, qui porte `protocolVersion`, est toujours détecté). Nous
publions les DEUX scores (référence LSP 3, corrigé 0). Ajout au corpus en v1.3.

Limite du négatif LSP : les MESSAGES LSP sont authentiques, mais leur TRANSPORT
ici (JSON-RPC LSP sur HTTP) est artificiel. En pratique, LSP passe par stdio ou
par WebSocket, pas par des POST HTTP comme nous l'avons simulé. Ce négatif
éprouve donc la confusabilité de la méthode `initialize` au niveau applicatif,
pas un déploiement LSP réaliste sur le fil. Le constat (initialize partagé, à
discriminer par `protocolVersion`) reste valable quel que soit le transport.

## Limites

- Trois logiciels, trafic de laboratoire que NOUS avons produit (requêtes
  représentatives, non exhaustives). Un déploiement verrait d'autres méthodes
  et d'autres volumes.
- Ces négatifs sont en clair : ils éprouvent la discrimination d'enveloppe, pas
  le cas chiffré (déjà discuté en partie 2).
- Méthodes partagées : le cas réel du `initialize` partagé avec LSP a été
  trouvé et traité (M6.3, discriminateur `protocolVersion`). Il resterait un
  piège si un protocole tiers réutilisait par coïncidence une méthode
  SPÉCIFIQUE à MCP (par ex. `tools/call`, `server/discover`) avec la même
  sémantique de nom ; non observé dans la nature à notre connaissance.

# Partie 4 : rejeu avec de VRAIS clients MCP (M7.1)

## Pourquoi

Les parties précédentes mesurent les sondes sur du trafic que NOUS avons forgé
(payloads JSON-RPC envoyés par curl vers de vrais serveurs). Objection d'un
relecteur : « vos sondes détectent votre trafic, pas ce qu'une vraie
bibliothèque cliente émet sur le fil ». Cette partie lève l'objection en
pilotant les mêmes cibles avec les SDK officiels, puis en passant les deux
sondes sur la session réelle.

## Protocole

Deux clients réels, versions figées :

- TypeScript `@modelcontextprotocol/sdk` 1.23.0 (`scripts/client-reel-ts/`) ;
- Python `mcp` 2.3.0 (`scripts/client-reel-py/`).

Chaque client fait une session complète et légitime (`initialize`,
`notifications/initialized`, `tools/list`, `tools/call`) vers une cible du lab.
Capture sur l'espace réseau de la cible, puis les deux sondes, sans et avec la
politique. Scripts : `scripts/capturer_clients_reels.sh` (TS) et
`scripts/capturer_clients_reels_py.sh` (Python). Captures et comptes versionnés
dans `datasets/mcp-rachidar-corpus-v1/clients-reels/`.

Mesure faite D'ABORD avec le code gelé (tag `v0.9.1-gel-article`) : les chiffres
ci-dessous sont le score A. Aucune correction du code de détection n'a été jugée
nécessaire ici (voir « Lecture »).

## Résultats (2026-11-02, score A)

| Capture | Client réel | Serveur | Sonde | Sans politique | Avec politique |
|---------|-------------|---------|-------|----------------|----------------|
| dnsrebind-vuln | TS 1.23.0 | SDK TS 1.23.0 | PCAP | AUTH 4, INVENTAIRE 1, REBINDING 4 | AUTH 4, INVENTAIRE 1, VERSION 4 |
| dnsrebind-vuln | TS 1.23.0 | SDK TS 1.23.0 | Zeek | AUTH 4, INVENTAIRE 1, REBINDING 5 | AUTH 4, INVENTAIRE 1, VERSION 5 |
| pinot-vuln | TS 1.23.0 | mcp-pinot 3.0.1 | PCAP | AUTH 4, INVENTAIRE 1, REBINDING 4 | AUTH 4, INVENTAIRE 1, VERSION 4 |
| pinot-vuln | TS 1.23.0 | mcp-pinot 3.0.1 | Zeek | AUTH 4, INVENTAIRE 1, REBINDING 5 | AUTH 4, INVENTAIRE 1, VERSION 5 |
| dnsrebind-vuln-python | Python 2.3.0 | SDK TS 1.23.0 | PCAP | AUTH 4, INVENTAIRE 1, REBINDING 4 | AUTH 4, INVENTAIRE 1, VERSION 3 |
| dnsrebind-vuln-python | Python 2.3.0 | SDK TS 1.23.0 | Zeek | AUTH 4, INVENTAIRE 1, REBINDING 4 | AUTH 4, INVENTAIRE 1, VERSION 3 |

| mcp-2026-07-28-python | Python 2.3.0, `mcp.Client` (2026-07-28) | target-mcp-2026 (Python 2.3.0) | PCAP | AUTH 3, INVENTAIRE 1, REBINDING 3 | AUTH 3, INVENTAIRE 1 |
| mcp-2026-07-28-python | Python 2.3.0, `mcp.Client` (2026-07-28) | target-mcp-2026 (Python 2.3.0) | Zeek | AUTH 3, INVENTAIRE 1, REBINDING 3 | AUTH 3, INVENTAIRE 1 |

(AUTH = AUTH_ABSENTE, INVENTAIRE = INVENTAIRE_OUTILS_EXPOSE, REBINDING =
REBINDING_DNS, VERSION = VERSION_PROTOCOLE_OBSOLETE.) La dernière capture a été
ajoutée en mission 7-bis (2026-11-02), mesurée sur le code `v0.9.2-gel-article`.

### Attendu contre obtenu, par scénario (mission 7-bis, 7B.3)

Les sessions de vrais clients ne sont pas étiquetées flux par flux comme le
corpus principal : le nombre de requêtes dépend du SDK. L'« attendu » est donc
la FAMILLE d'alertes prévue à partir des règles, et l'« obtenu » le compte
mesuré (sonde PCAP ; Zeek identique sauf l'écart SSE du client TS, voir
Lecture). Le faux positif REBINDING_DNS sans politique est ATTENDU et publié
comme faux positif.

| Scénario | Sans politique : attendu | Sans politique : obtenu | Avec politique : attendu | Avec politique : obtenu | Accord |
|----------|--------------------------|-------------------------|--------------------------|-------------------------|--------|
| dnsrebind-vuln, client TS (héritée) | AUTH, INVENTAIRE, REBINDING (faux positif) | AUTH 4, INVENTAIRE 1, REBINDING 4 | AUTH, INVENTAIRE, VERSION | AUTH 4, INVENTAIRE 1, VERSION 4 | oui / oui |
| pinot-vuln, client TS (héritée) | AUTH, INVENTAIRE, REBINDING (faux positif) | AUTH 4, INVENTAIRE 1, REBINDING 4 | AUTH, INVENTAIRE, VERSION | AUTH 4, INVENTAIRE 1, VERSION 4 | oui / oui |
| dnsrebind-vuln, client Python handshake (2025-11-25) | AUTH, INVENTAIRE, REBINDING (faux positif) | AUTH 4, INVENTAIRE 1, REBINDING 4 | AUTH, INVENTAIRE, VERSION | AUTH 4, INVENTAIRE 1, VERSION 3 | oui / oui |
| target-mcp-2026, client Python moderne (2026-07-28) | AUTH, INVENTAIRE, REBINDING (faux positif) | AUTH 3, INVENTAIRE 1, REBINDING 3 | AUTH, INVENTAIRE, PAS de VERSION | AUTH 3, INVENTAIRE 1 | oui / oui |

Bilan : 4 scénarios sur 4 conformes à l'attendu, sans et avec politique. Sans
politique, 14 alertes REBINDING_DNS sur 4 scénarios sont des FAUX POSITIFS (le
vrai client adresse le serveur par son nom DNS interne) ; elles disparaissent
toutes avec la politique. Remarque sur VERSION 3 au lieu de 4 pour le client
Python handshake (vérifiée dans la capture) : ce client PROPOSE `2025-11-25`
dans son `initialize`, version que la politique accepte, donc pas d'alerte sur
cette requête ; le serveur TS 1.23.0, plus ancien, répond `2025-06-18`, et les 3
requêtes suivantes portent cet en-tête obsolète, d'où 3 alertes. Le client TS,
lui, propose d'emblée `2025-06-18` (4 alertes). La règle se comporte comme prévu.

## Lecture

- **Le trafic d'un vrai client officiel est détecté.** Une session légitime
  d'un SDK officiel face à un serveur vulnérable déclenche AUTH_ABSENTE,
  INVENTAIRE_OUTILS_EXPOSE et (politique chargée) VERSION_PROTOCOLE_OBSOLETE,
  sur deux implémentations clientes et deux stacks serveur. Les sondes ne
  dépendent donc pas de notre façon de forger les requêtes.
- **Le faux positif REBINDING_DNS est le comportement attendu, pas un défaut.**
  Sans politique, le vrai client adresse le serveur par son nom DNS interne ;
  le seul ensemble d'hôtes « sûrs » par défaut est {localhost, 127.0.0.1, ::1,
  IP du serveur}, donc un nom DNS non déclaré est signalé (scénario L08, déjà
  documenté). La politique déclarative déclare l'hôte interne et le faux
  positif disparaît. C'est précisément la raison d'être de la couche
  gouvernance ; le code de détection n'a pas été modifié.
- **Écart de comptage entre sondes (client TS seulement).** Le SDK TypeScript
  ouvre un flux SSE par une requête `GET` séparée, que Zeek compte comme une
  requête HTTP de plus (5 au lieu de 4). La sonde PCAP ne la compte pas comme
  requête MCP (pas de corps JSON-RPC). Le client Python ne produit pas cet écart
  (PCAP = Zeek). Les familles d'alertes sont identiques dans tous les cas : la
  différence porte sur un décompte, pas sur une détection manquée.

## Limites

- **Flux d'attaque hors de portée d'un vrai client.** Un client légitime n'émet
  ni Host usurpé (rebinding) ni désynchronisation en-tête/corps : ce sont par
  nature des requêtes trafiquées, et le `fetch` de Node interdit de réécrire
  l'en-tête `Host`. Les flux d'attaque restent donc forgés (captures
  principales du corpus) ; cette partie couvre les flux légitimes-mais-
  vulnérables qu'un vrai client produit réellement.
- **Révision 2026-07-28 : erreur corrigée en mission 7-bis.** La version M7.1 de
  cette partie affirmait qu'aucun SDK publié ne négociait 2026-07-28. C'était
  FAUX : le constat M5.5 ne vaut que pour le SDK TypeScript 2.4.0. [RECTIFIÉ le 2026-12-11 : faux aussi pour TypeScript, voir docs/CONFORMITE.md.] Le SDK Python
  2.3.0 déclare 2026-07-28 comme `LATEST_PROTOCOL_VERSION`, mais son
  `ClientSession.initialize()` est plafonné à `LATEST_HANDSHAKE_VERSION`
  (2025-11-25) ; seule l'API haut niveau `mcp.Client(url, mode="auto")` sonde
  `server/discover` et adopte 2026-07-28. C'est ce qui nous avait trompés.
  La capture `mcp-2026-07-28-python` est du vrai trafic 2026-07-28 (marqueurs
  `server/discover` et `_meta io.modelcontextprotocol/protocolVersion`), bien
  détecté par les deux sondes. Restent forgés : les flux d'ATTAQUE 2026
  (désynchronisation), comme tous les flux d'attaque.
- **MCP Inspector CLI : tenté, non applicable à cette version figée.** Le CLI de
  `@modelcontextprotocol/inspector` 0.14.1 ne gère, côté transport, que `stdio`
  et l'ancien HTTP+SSE (il force la route `/sse`) ; il n'implémente pas le
  transport Streamable HTTP. Nos cibles étant en Streamable HTTP (POST `/mcp`),
  l'Inspector CLI renvoie un 404 sur `/sse` et ne peut pas les exercer en ligne
  de commande (vérifié dans `node_modules/.../inspector-cli/build/transport.js`,
  qui n'a aucune branche `streamable-http`). Ce n'est pas un défaut de nos
  sondes : les deux SDK officiels (TS, Python) établissent déjà le résultat.

# Partie 6 : TLS et journal de proxy inverse (M8.2)

## Pourquoi

Objection 1 : en TLS sans déchiffrement, les sondes réseau ne voient rien du
contenu. Idée testée : un proxy inverse qui termine le TLS peut journaliser les
en-têtes que la révision 2026-07-28 ajoute (`Mcp-Method`, `Mcp-Name`,
`MCP-Protocol-Version`) et la seule présence d'une authentification, sans lire
le corps. Nouvelle sonde : `analyzer/proxy_parser.py`, mêmes règles
(`mcp_common.py`, `politique.py`).

## Protocole

`bash scripts/banc_proxy.sh` puis `python scripts/analyser_proxy.py`.
nginx 1.27.3 (image `nginx:1.27.3-alpine`, empreinte
`sha256:814a8e88df978ade80e584cc5b333144b9372a8e3c98872d07137dbf3b44d0e4`)
termine un TLS 1.3 à certificat auto-signé du labo (non versionné) devant
`target-mcp-2026`, sous le nom public `mcp-2026.lab`. Le même trafic est
observé en cinq points : le journal du proxy ; Zeek (avec notre paquet) et la
sonde PCAP sur le segment client vers proxy, CHIFFRÉ ; Zeek et la sonde PCAP sur
le segment proxy vers serveur, EN CLAIR. Même politique pour toutes les sondes :
une copie de celle du labo qui déclare en plus le nom public. Alertes rattachées
aux scénarios par fenêtre temporelle (les ports diffèrent de part et d'autre du
proxy). P01 est le vrai client officiel Python en révision 2026-07-28 ; P02 à
P08 sont des requêtes construites. Preuves : `docs/proxy_m8_2/`.

## Résultats (2026-11-03)

Abréviations : AUTH = AUTH_ABSENTE, INVENTAIRE = INVENTAIRE_OUTILS_EXPOSE,
OUTIL = OUTIL_NON_AUTORISE, VERSION = VERSION_PROTOCOLE_OBSOLETE, DESYNC =
DESYNC_EN_TETE_CORPS, REBINDING = REBINDING_DNS.

| Scénario | Attendu | Réponse | Proxy (journal) | Zeek, TLS | PCAP, TLS | Zeek, clair | PCAP, clair |
|---|---|---|---|---|---|---|---|
| P01 vrai client 2026-07-28, sans auth | AUTH, INVENTAIRE | 200 | AUTH, INVENTAIRE | aucune | aucune | AUTH, INVENTAIRE | AUTH, INVENTAIRE |
| P02 tools/list authentifié | aucune | 200 | aucune | aucune | aucune | aucune | aucune |
| P03 tools/call d'un outil non autorisé | AUTH, OUTIL | 200 | AUTH, OUTIL | aucune | aucune | AUTH, OUTIL | AUTH, OUTIL |
| P04 désynchronisation (en-tête tools/list, corps tools/call) | AUTH, DESYNC | 400 | **AUTH, INVENTAIRE** (trompé) | aucune | aucune | AUTH, DESYNC | AUTH, DESYNC |
| P05 version 2025-06-18 en en-tête | AUTH, INVENTAIRE, VERSION | 400 | AUTH, INVENTAIRE, VERSION | aucune | aucune | AUTH, INVENTAIRE, VERSION | AUTH, INVENTAIRE, VERSION |
| P06 Host usurpé | REBINDING | **200** | REBINDING | aucune | aucune | **aucune** | **aucune** |
| P07 héritée : initialize sans en-tête MCP | AUTH, VERSION | 200 | **aucune** | aucune | aucune | AUTH, VERSION | AUTH, VERSION |
| P08 héritée : tools/list, version en en-tête | AUTH, INVENTAIRE, VERSION | 400 | VERSION seule | aucune | aucune | AUTH, INVENTAIRE, VERSION | AUTH, INVENTAIRE, VERSION |

Alertes de niveau serveur : HOTES_MULTIPLES dans le journal du proxy seulement
(le même serveur vu sous `mcp-2026.lab` et sous le Host usurpé). Sur le segment
chiffré, Zeek ne produit qu'un `ssl.log` : 8 connexions TLS 1.3 vers le nom
`mcp-2026.lab`, sans aucune information MCP.

Vérification de minimisation : le jeton envoyé par P02 et P06 n'apparaît nulle
part dans le journal du proxy (0 occurrence) ; seul `auth_present` vaut vrai
sur ces 2 lignes.

## Lecture

| Point d'observation | Scénarios entièrement justes | Commentaire |
|---|---|---|
| Sonde réseau devant le proxy (TLS) | 1/8 (le seul cas sain) | aveugle : objection 1 confirmée |
| Journal du proxy | 5/8 ; 5/6 sur la révision 2026-07-28 | seul à voir le rebinding ; trompé par la désynchronisation ; aveugle ou partiel sur l'époque héritée |
| Sonde derrière le proxy (clair) | 7/8 | voit tout sauf le rebinding, car le proxy réécrit le Host |

- **Pour la révision 2026-07-28, le journal de proxy restaure l'essentiel de la
  détection malgré le TLS** : authentification absente, inventaire, outil non
  autorisé, version obsolète, et même le rebinding. Il le fait sans lire le
  corps, avec un journal minimal.
- **Il est trompé par la désynchronisation** (P04) : il croit l'en-tête et lève
  un INVENTAIRE alors que le corps appelle un outil. Le serveur conforme a
  refusé la requête (400) : le résultat porté par l'alerte (ERREUR) en abaisse
  la sévérité, mais le type est faux. Seule une sonde qui lit le corps détecte
  la désynchronisation.
- **L'époque héritée lui échappe** (P07, P08) : sans `Mcp-Method`, la méthode est
  dans le corps.
- **Réécrire le Host neutralise la protection anti-rebinding du serveur** (P06
  accepté, 200). Constat de déploiement, consigné dans
  `docs/DEPLOIEMENT_PROXY.md` : c'est au proxy de refuser un Host inconnu.
- Proxy et sonde derrière le proxy sont COMPLÉMENTAIRES : leur union est juste
  sur les 8 scénarios.

## Limites

- Un seul proxy (nginx 1.27.3, configuration du labo), un seul serveur, 8
  scénarios. L'exemple Envoy de `docs/DEPLOIEMENT_PROXY.md` n'est pas testé.
- `Mcp-Name` et `Mcp-Method` sont déclaratifs : un client qui ment n'est
  démasqué que par une lecture du corps.
- Le rattachement par fenêtre temporelle suppose des scénarios espacés (1,5 s) ;
  il ne convient pas tel quel à du trafic concurrent.

## M9.0 : proxy durci (refus d'un Host inconnu), scores A et B

Constat de M8.2 : le proxy réécrit le Host vers le nom interne, ce qui
neutralise la protection anti-rebinding du serveur (P06 accepté, 200). Réponse :
une configuration nginx durcie (`proxy/nginx/nginx-durci.conf`) dont le bloc
serveur par défaut refuse (421) tout Host autre que le nom public. Même banc,
même trafic.

| Mesure | Réponse à P06 (Host usurpé) | Journal du proxy pour P06 | Autres scénarios |
|---|---|---|---|
| M8.2, configuration permissive (publié) | 200 (accepté) | REBINDING | (tableau ci-dessus) |
| M9.0, configuration durcie, parseur v0.9.4 (score A) | **421 (refusé)** | **aucune** : tentative bloquée mais INVISIBLE | identiques à M8.2 |
| M9.0, configuration durcie, parseur corrigé (score B) | 421 (refusé) | **REBINDING** (`refusee_par_proxy`, résultat ERREUR, sévérité MOYENNE) | identiques à M8.2 |

Lecture : durcir le proxy bloque l'attaque, mais avec le parseur de la mission 8,
la tentative disparaissait de TOUTES les sondes (le proxy ne la transmet pas,
et le parseur ignorait les lignes sans serveur en amont). Correction (score B) :
le journal note l'écouteur du proxy (`$server_addr`, `$server_port`), et
`proxy_parser.py` rattache une requête refusée par le proxy à cet écouteur en
n'y appliquant QUE REBINDING_DNS (les autres règles jugent un serveur MCP, qui
n'a jamais reçu la requête) et en la tenant hors des agrégats de serveur. 3
tests ajoutés.

Non-régression : avec le parseur corrigé et le nouveau format de journal, la
configuration permissive redonne EXACTEMENT le tableau de M8.2 (vérifié par
comparaison). Preuves : `docs/proxy_m9_0/`. Le jeton n'apparaît toujours nulle
part dans les journaux.

Choix de conception à faire valider (plusieurs options défendables) : une
requête refusée par le proxy est rattachée à l'adresse réellement contactée
(l'écouteur du proxy), plutôt qu'au service déclaré derrière lui ou à un type
d'alerte nouveau. Ce choix ne suppose rien que le journal ne dise.

## M9.0d : Envoy testé au même banc que nginx, scores A et B (2026-11-09)

L'exemple Envoy publié en M8.2 n'avait jamais été exécuté. Il est désormais
testé (image figée `envoyproxy/envoy:v1.34.1`,
`sha256:007da57c2c328a90bd4e6d99b70bd899132f1b4a9426ccafe25437cf84a60c14`),
même banc (`scripts/banc_proxy.sh`, `PROXY=envoy`), mêmes 8 scénarios, mêmes 5
points d'observation. Seules les lignes qui diffèrent de nginx sont montrées ;
toutes les autres cellules sont identiques au tableau nginx correspondant.

| Configuration Envoy | Parseur | P02 (authentifié, sain) | P06 (Host usurpé) | Niveau serveur (proxy) |
|---|---|---|---|---|
| initiale (`host` = `%REQ(:AUTHORITY)%`, sans `tls_inspector`) | v0.9.4 (A) | **AUTH, INVENTAIRE** (faux positif) | AUTH, INVENTAIRE ; **rebinding invisible** | aucune |
| initiale | corrigé (B) | aucune | **aucune : rebinding invisible, en silence** | aucune |
| permissive corrigée (`proxy/envoy/envoy.yaml`) | v0.9.4 (A) | **AUTH, INVENTAIRE** (faux positif) | AUTH, INVENTAIRE, REBINDING | HOTES_MULTIPLES |
| permissive corrigée | corrigé (B) | aucune | REBINDING | HOTES_MULTIPLES |
| durcie (`proxy/envoy/envoy-durci.yaml`) | v0.9.4 (A) | **AUTH, INVENTAIRE** (faux positif) | 421, REBINDING | aucune |
| durcie | corrigé (B) | aucune | 421, REBINDING (`refusee_par_proxy`, MOYENNE) | aucune |

Les deux lignes B des configurations corrigées sont IDENTIQUES, cellule par
cellule, aux tableaux nginx correspondants (permissif de M9.0 et durci score B),
vérifié par `diff`.

Trois défauts trouvés en exécutant enfin l'exemple :

1. **Host réécrit dans le journal** (configuration) : Envoy journalise les
   en-têtes APRÈS que le routeur les a modifiés en place ; avec
   `host_rewrite_literal`, `%REQ(:AUTHORITY)%` donne le nom interne et le Host
   usurpé disparaît. Correction : le filtre `header_mutation`, placé avant le
   routeur, recopie le Host reçu dans `x-mcp-rachidar-host-origine` en ÉCRASANT
   toute valeur fournie par le client. Vérifié par un essai d'en-tête forgé dans
   les deux sens (Host usurpé avec en-tête « légitime », Host légitime avec
   en-tête « usurpé ») : le journal porte chaque fois le vrai Host
   (`docs/proxy_m9_0/envoy_entete_forge_mcp_access.log`).
2. **SNI vide** (configuration) : `%REQUESTED_SERVER_NAME%` reste `null` sans le
   filtre d'écoute `tls_inspector`. Ajouté.
3. **`auth_present` en chaîne** (parseur) : la commande `%CEL(...)%` sort `"true"`
   ou `"false"` (texte), nginx un booléen JSON ; `proxy_parser.py` ne reconnaissait
   que le booléen, d'où AUTH_ABSENTE à tort sur tout client authentifié. Corrigé
   (`_auth_presente`), 4 tests ajoutés au format Envoy (nombres, `null`, chaîne).

L'expression CEL de présence (`'authorization' in request.headers || ...`),
marquée « à vérifier » en M8.2, fonctionne en v1.34.1 : `true` sur P02 et P06 (les deux scénarios
authentifiés) seulement, et le jeton n'apparaît dans aucun journal. Les prédictions écrites
en M8.2 sans test étaient en partie fausses : un en-tête absent sort `null` (et non
`"-"`), et le port client est bien disponible (`%DOWNSTREAM_REMOTE_PORT%`).

Remarque : `envoy --mode validate` plante sur cette version (« ThreadLocalInjectableSingleton
used prior to initialization ») même avec une configuration qui démarre et
fonctionne ensuite normalement ; seul le démarrage réel a servi de juge. Cause
non analysée. Preuves : `docs/proxy_m9_0/correspondance_envoy_*` et
`envoy_*_mcp_access.log`. Nouvelle option `--origine proxy-envoy` du parseur pour
étiqueter les alertes.

## M9.1 : sonde active de confirmation (2026-11-09)

Détail, sources et garde-fous : `docs/SONDE_ACTIVE.md` ; preuves :
`docs/sonde_active_m9_1/`. Démonstration reproductible :
`scripts/demo_sonde_active.sh` puis `scripts/analyser_sonde_active.py`, trois
passages complets, résultats identiques.

- Serveur MCP en HTTPS protégé (SDK officiel, nouvelle cible) : la sonde passive
  ne voit que la poignée de main TLS ; la sonde active le classe `MCP_PROTEGE`
  (401 Bearer et métadonnées RFC 9728), sans contourner l'authentification.
- Serveur en clair : `MCP_CONFIRME` ; service HTTP non MCP : `NON_MCP` ; port
  fermé et adresse absente : `INJOIGNABLE` ; adresse hors plage : refusée,
  0 paquet sur 344 dans la capture de la sonde.
- Balayage sans candidat passif : les deux serveurs retrouvés (29 requêtes,
  50 s). Sans aucun nom connu, le serveur NON protégé devient `INDETERMINE`
  (421 de sa protection anti-rebinding) : limite mesurée.
- 66 requêtes envoyées : 62 server/discover, 1 initialize, 3 GET de métadonnées ;
  jamais tools/call ; 0 en-tête d'authentification sur les 9 requêtes en clair
  lisibles par Zeek ; écart minimal entre deux envois 1,000 s.

Scores A et B, sondes passives sur le trafic de NOTRE sonde active (même
capture) :

| Politique | Zeek | PCAP |
|---|---|---|
| A : sans `adresses_source` | 12 alertes (AUTH_ABSENTE 9, HOTES_MULTIPLES 1, SERVEUR_NON_DECLARE 2) | 12, même répartition |
| B : avec `adresses_source` | 0 (9 requêtes écartées et comptées) | 0 (17 messages écartés et comptés) |

Corpus de développement après la correction : PCAP et Zeek 48/48, avec et sans
politique. pytest 212, Sigma propre.

## M9.2 : usage de serveurs MCP publics (SNI, DNS, registre officiel), 2026-11-09

Détail et choix : `docs/REGISTRE_MCP.md` ; instantané : `datasets/registre-mcp/`
(60 358 serveurs, 30 404 noms d'hôte indexés, CC0) ; preuves :
`docs/registre_m9_2/`.

- Faux positifs sur trafic tiers ANTÉRIEUR à MCP (CTU 2017) : 1 alerte sur
  4 878 noms distincts (CTU-Normal-32 : `gtmetrix.com`, nom générique, BASSE) ;
  0 sur 1 210 (CTU-Normal-23). Toute alerte y est forcément fausse.
- Laboratoire (noms réels du registre simulés par un DNS du labo, trafic généré
  par nous) : connexion TLS vers un nom évocateur MOYENNE, vers un nom générique
  BASSE, DNS seul BASSE, nom hors registre rien ; mêmes alertes SNI par la sonde
  PCAP ; liste blanche efficace. 0 trame émise par le client hors du labo.
- Limites : instantané daté, noms génériques (faux positifs structurels),
  ECH et DNS chiffré non mesurés, pays de destination non fait.

## M9.3 : inventaire des postes par osquery (2026-11-09)

Détail : `docs/INVENTAIRE_POSTE.md` ; preuves : `docs/osquery_m9_3/`. osquery
officiel 5.17.0 (image `osquery/osquery:5.17.0-ubuntu24.04`,
`sha256:e69a308fd35dc9e2c1cffc4ff5a2ddc1adbfb7cb4dfd6d90bc567554ddd7cebb`) sur
un poste simulé : cinq configurations, trois vrais serveurs du SDK officiel,
deux leurres.

| Passage | Configurations | Serveurs | Ports | Faux serveurs |
|---|---|---|---|---|
| premier passage réel (A) | 1 sur 5 | 8 lignes avec doublons | 0 sur 2 | 1 (osquery lui-même) |
| après correction (B) | 5 sur 5 | 3, sans doublon | 2 sur 2 (dont 1 exposé au réseau) | 0 |

Leurres : aucun retenu. Faux secret de test : 0 occurrence dans les événements
MCP-RachiDAR, présent dans la sortie brute des processus d'osquery. Événements
versés dans Neo4j et relus. Limites : postes gérés seulement, heuristique de
ligne de commande, linux seul éprouvé, une seule démonstration.

## M9.4 : pistes expérimentales (2026-11-09)

**Classifieur de forme du trafic chiffré** (`docs/CLASSIFIEUR_TLS.md`, résultats
`docs/classifieur_m9_4/`) : arbre de profondeur 3 sur la forme des flux
(conn.log). Apprentissage : 82 flux MCP chiffrés générés par nous et 10 246 flux
TLS de CTU-Normal-32 ; test : 73 flux et 3 076 flux de CTU-Normal-23.

| Jeu | Précision | Rappel | Fausses alertes par heure |
|---|---|---|---|
| apprentissage | 0,271 | 1,000 | 55,9 |
| test | 0,900 | 0,986 | 3,7 |
| test, autre outil (contrôle ajouté après coup) | 0,864 | 0,654 | 3,7 |
| référence « flux >= 30 s », test | 0,002 | 0,027 | 554,8 |

Lecture : biais du générateur démontré (symétrie de l'outil echo), mondes
différents (labo contre 2017) ; piste NON concluante, non intégrée. Constat
utile : l'heuristique « flux >= 30 s » de la sonde active est inutilisable.

**eBPF** (`docs/ETUDE_EBPF.md`) : étude écrite seulement (outils vérifiés : BCC
sslsniff, eCapture, Apache-2.0) ; non recommandé hors dernier recours sur des
serveurs de l'organisation ; aucune implémentation sans décision d'AGRO.

## M9.5 : fusion des vues, éphémérité hybride, couverture (2026-11-09)

- **Fusion** (`docs/FUSION.md`, preuves `docs/fusion_m9_5/`) : un serveur réel
  (notes-mcp du poste simulé) vu en même temps par l'agent du poste, la sonde
  passive et la sonde active devient UN serveur, trois sources, confiance haute,
  corroboré, exposé, sans authentification, relu dans Neo4j. Erreur corrigée
  avant publication : deux serveurs PUBLICS sur la même adresse étaient
  fusionnés (règle retirée : un hébergeur partage ses adresses).
- **Éphémérité hybride** (`docs/EXP_EPHEMERITE.md`) : en simulation, l'hybride
  domine passif et actif à tout niveau de trafic ; fantôme : 61,3 % au pas T
  (composante active seule). Réel (même passage du 2026-11-02) : hybride observé
  5/8, fantômes 2/4 (les 2 autres invisibles à tout détecteur). Sortie par
  défaut du simulateur inchangée (score A reproductible).
- **Couverture** (`docs/COUVERTURE.md`) : huit situations, cinq sources ; restent
  invisibles le contenu chiffré sans point de terminaison contrôlé et les
  appareils non gérés parlant à un serveur hors registre.

## Décisions du point d'étape de la mission 9 : scores A et B

**Domaines mixtes** (registre traité comme donnée non fiable, docs/REGISTRE_MCP.md) :

| Données (mêmes fichiers) | A (règle M9.2) | B (domaines mixtes) |
|---|---|---|
| CTU-Normal-32 | 1 alerte BASSE (`gtmetrix.com`) | 0 alerte, 1 inventaire INFO |
| CTU-Normal-23 | 0 | 0 |
| Démonstration M9.2, Zeek | 3 alertes | 2 alertes, 1 inventaire |
| Démonstration M9.2, PCAP | 2 alertes | 1 alerte, 1 inventaire |

Prix : 74 % des noms du registre (génériques) n'alertent plus sur leur seul nom.

**Fixture négative réécrite** (`tests/fixtures/negatif_synthetique.pcap`, fuite de
la MAC réelle trouvée par le contrôle des fuites) : avant et après, 0 serveur MCP,
0 alerte (3 tests inchangés). Contrôle des fuites sur l'arbre versionné : avant
2 constats (MAC universelle, adresses hors labo, même fichier), après 0.

**Filtre de notre propre sondage corrélé au journal** (décision du superviseur,
docs/SONDE_ACTIVE.md) : même capture, sans filtre 12 alertes (Zeek et PCAP),
adresse seule sans journal 12, adresse + journal corrélé 0 (9 requêtes écartées).
Usurpation de l'adresse de la sonde : détectée (test).

## M9.7 : des alertes aux constats, scores A et B

Règle des deux scores : A = événements bruts présentés comme alertes (comportement
publié jusqu'à M9.6) ; B = constats (serveur) et alertes client, l'inventaire INFO
n'étant pas présenté (analyzer/constats.py, principe et tableau de classement dans
docs/SEVERITE.md). MÊME code de sonde, MÊMES captures : seule la présentation change.

### AUTH_ABSENTE, résultat par résultat (score A, à la demande du superviseur)

Sonde PCAP, politique du dépôt, corpus de développement, clients réels et test à
l'aveugle (`scripts/compter_alertes.py`) :

| Résultat | Levée (A) | Sévérité (A) | Nombre | Devient (B) |
|---|---|---|---|---|
| ACCEPTE | oui | CRITIQUE | 33 | constat ACCES_SANS_AUTH (sévérité de la pire preuve) |
| REFUS_AUTH (401/403) | oui | BASSE | 3 | inventaire SERVEUR_PROTEGE, `protege = true` dans Neo4j |
| ERREUR, code 400 | oui | HAUTE | 5 | constat ACCES_SANS_AUTH BASSE (refus du contenu après les barrières) |
| ERREUR, code 404 | oui | HAUTE | 3 | inventaire AUTH_NON_CONCLUSIVE (perte, voir plus bas) |
| INCONNU | oui | HAUTE | 0 | inventaire AUTH_NON_CONCLUSIVE |

### Parcours OAuth complet d'un client officiel (exigé : zéro alerte)

Trafic GÉNÉRÉ PAR NOUS : client SDK Python mcp 2.3.0 (`ClientCredentialsOAuthProvider`)
contre la cible protégée (SDK officiel, jetons JWT vérifiés, en clair pour la sonde
passive), serveur d'autorisation du labo (`scripts/as_labo.py`). Séquence observée par
Zeek : POST /mcp 401, métadonnées RFC 9728 (200), métadonnées RFC 8414 (200), /token
(200), puis 3 POST /mcp 200 avec jeton (outils listés, un appel). Preuves :
`docs/oauth_m9_7/`, script `scripts/demo_oauth.sh`. Résultats IDENTIQUES pour les
deux sondes :

| Configuration | A : événements bruts | B : présentés | B : inventaire |
|---|---|---|---|
| sans politique | 5 (AUTH_ABSENTE 401, REBINDING_DNS 401 et 3 x 200) | 2 : REBINDING_CONFIRME HAUTE, TENTATIVE_REBINDING MOYENNE | SERVEUR_PROTEGE |
| politique du dépôt (serveur absent) | 6 (idem + SERVEUR_NON_DECLARE) | 3 : les mêmes + SERVEUR_NON_DECLARE HAUTE | SERVEUR_PROTEGE |
| serveur déclaré dans la politique | 1 (AUTH_ABSENTE 401) | **0** | SERVEUR_PROTEGE |

Lecture honnête : la consigne « zéro alerte » est tenue pour l'AUTHENTIFICATION dans
les trois configurations (le 401 du parcours ne produit plus qu'un inventaire), et
tenue au total SEULEMENT quand le serveur est déclaré. Sinon, deux défauts connus
restent : le faux positif L08 (le client joint le serveur par un nom court sans
point, pris pour un rebinding faute de déclaration) et le serveur non déclaré, qui
est le comportement voulu de la gouvernance. Guide pour déclarer :
docs/ECRIRE_SA_POLITIQUE.md.

### Volume présenté à l'analyste, avant (A) et après (B)

Sonde PCAP, politique du dépôt (`scripts/volume_constats.py`) ; démo : sonde Zeek en
direct. Un constat est identifié par (adresse, port) : dans un jeu de plusieurs
captures, un même serveur du labo (adresses fixes depuis M4.6) donne un seul constat.

| Jeu | Alertes AVANT (événements bruts) | Constats | Alertes client | Total APRÈS (présenté) | Inventaire (non présenté) | Gravités après |
|---|---|---|---|---|---|---|
| corpus (développement) | 74 | 17 | 2 | 19 | 6 | CRITIQUE 3, HAUTE 8, MOYENNE 8 |
| clients réels | 30 | 5 | 0 | 5 | 0 | CRITIQUE 3, MOYENNE 2 |
| test à l'aveugle | 19 | 9 | 1 | 10 | 3 | CRITIQUE 1, HAUTE 3, MOYENNE 5, BASSE 1 |
| négatifs difficiles (non MCP) | 0 | 0 | 0 | 0 | 0 | - |
| trafic tiers CTU (133 Mo) | 0 | 0 | 0 | 0 | 0 | - |
| démo 30 min corrigée (2026-11-12) | 179 | 6 | 0 | 6 | 0 | CRITIQUE 1, HAUTE 4, MOYENNE 1 |

Démo de 30 minutes, trafic GÉNÉRÉ PAR NOUS (normal, attaques, serveur éphémère) :

| Run | Lignes du journal | Événements uniques | Présenté (B) |
|---|---|---|---|
| 2026-11-10, script de démo DÉFECTUEUX (score A de la mesure) | 5 677 | 152 | 4 constats, 1 alerte client |
| 2026-11-12, script corrigé (score B) | 179 | 179 | 6 constats |

Le run défectueux recopiait ses événements (docs/demo/README.md, correction de M9.7)
et sa désynchronisation était refusée (outil inconnu de la cible) ; le run corrigé
voit la désynchronisation ACCEPTÉE (DESYNC_ACCEPTEE HAUTE, ACCES_SANS_AUTH
CRITIQUE sur la cible non conforme). Latence requête -> alerte : médiane 9,0 s
(16 échantillons, 5,2 à 18,6 s), contre 22,8 s avant correction et 28,8 s publiés
en M6.7 (lien de cause probable, non démontré).

### Non-régression, les DEUX sondes

`scripts/correspondance_constats.py` (PCAP) et `--sonde zeek` (journaux Zeek du
corpus ; pour le test à l'aveugle, journaux produits par `scripts/generer_logs_zeek.sh`,
Zeek 9.0.0 + paquet, dans mesures/m9.7/zeek_aveugle) : résultats IDENTIQUES.
93 événements -> 18 constats, 2 alertes client, 9 inventaires. Flux porteurs d'un
vrai problème : **33 toujours signalés, 0 perdu**, 6 reclassés en inventaire par le
principe (3 Inspector 0.14.1 corrigé, 401 : voulu ; 3 Inspector 0.13.0 vulnérable,
404 : perte, ci-dessous). L'identité PCAP/Zeek a été vérifiée (événements Zeek
portant `uid_zeek`), elle n'est pas un artefact du script.

### Neo4j réel

Après peuplement par les événements du scénario OAuth : le serveur protégé
(172.20.10.45:6402) porte `protege = true` et son entrée SERVEUR_PROTEGE ; le
serveur ouvert de la démo (172.20.10.42:6401) ne l'a pas. Défaut hérité relevé :
ce serveur porte `vulnerabilites = ["CVE-2025-49596"]`, CVE de MCP Inspector, parce
que l'événement AUTH_ABSENTE porte cette CVE quel que soit le produit (même
étiquette dans les règles Sigma ; soumis au superviseur).

### Serveurs tiers (M9.6), trafic du client officiel

Calculé serveur par serveur (sonde PCAP, trafic de notre sonde active écarté) :
**38 événements bruts -> 9 constats ACCES_SANS_AUTH et 3 entrées d'inventaire**
(8 HAUTE, 1 BASSE ; le serveur protégé s03 : aucune alerte, inventaire
SERVEUR_PROTEGE). Piège de mesure rencontré : en concaténant les dix captures, deux
serveurs lancés l'un après l'autre sur le MÊME point d'accès (s14 et s25, tous deux
127.0.0.1:3000) fusionnaient en un seul constat (8 au lieu de 9). Ce n'est pas un
artefact du banc seulement : un constat est identifié par (adresse, port) ; deux
serveurs successifs au même point d'accès sont confondus en production aussi
(limite, objection 19).

### Perte assumée : MCP Inspector 0.13.0 (CVE-2025-49596)

Sans jeton, le proxy vulnérable répond `404 Session not found` ; A : 3 alertes
HAUTE ; B : inventaire AUTH_NON_CONCLUSIVE. Le seul discriminant (le texte de la
réponse) est propre à ce produit ; en faire une règle serait du surapprentissage
sur un cas de développement. Décision soumise au superviseur (docs/SEVERITE.md).

### Rebinding contre un serveur HTTPS au certificat légitime

Vérifié dans le laboratoire (docs/SEVERITE.md, section M9.7 ; preuves
docs/rebinding_https_m9_7/) : nom de l'attaquant -> échec TLS, aucune requête
HTTP ; nom légitime -> 401. La sonde passive voit le nom de l'attaquant dans le
SNI (2 sur 3 poignées de main), sans règle qui l'exploite (piste).

### Limites propres à M9.7

- La lecture « 400/422 = refus du contenu, donc après les barrières » n'est vérifiée
  que pour le SDK Python officiel (d'où la sévérité BASSE).
- Zeek ne lit pas le corps des réponses : une erreur JSON-RPC portée par un 200 est
  un constat BASSE pour la sonde PCAP et un succès pour Zeek (aucun cas dans le corpus).
- Un constat montre au plus 20 preuves ; le détail reste dans les événements bruts.
- Les sévérités sont des choix de conception, non validés par des analystes (M13.7).

## Mission 9-bis : consolidation des constats, scores A et B

### 9B.1 Version vulnérable connue ; CVE seulement si le produit est identifié

Base : extrait OSV versionné (`datasets/osv-mcp/`, 366 fiches touchant 20 858 paquets MCP
du registre, sources et licences vérifiées dans chaque fiche, reconstruit à l'identique).
Identification GÉNÉRIQUE du produit à partir du nom annoncé (nom exact de paquet, nom
de serveur du registre, ou nom sans « @auteur/ » s'il désigne UN seul paquet ; plusieurs
candidats = ambigu = pas de CVE).

**Ce que révèlent les serveurs tiers de M9.6** (identités relevées par la sonde PCAP) :
8 sur 10 annoncent un nom et une version (s03 refuse sans jeton, s14 échoue) ;
identification : 6 justes, 0 fausse, 2 refusées pour ambiguïté (`comfyui-mcp` : deux
paquets ; `placeroot` : npm et PyPI). Version ANNONCÉE différente du paquet installé
pour 2 serveurs sur 8 (s20 annonce 1.0.0 pour 1.3.9 ; s35 0.2.0 pour 0.2.1) :
l'identité est déclarative ET parfois fausse. Aucun des 10 n'a de version vulnérable
connue.

**MCP Inspector 0.13.0** (cible du labo, lectures seulement, jamais le point d'entrée
vulnérable) : aucune identité MCP (initialize : `500 {}`), aucun en-tête de version
(`X-Powered-By: Express`), `/health` et `/config` sans version. Il ne révèle pas sa
version : la perte de M9.7 reste documentée (objection 19). Observé au passage :
`/config` livre sans authentification l'environnement du proxy (HOME, PATH).

**Démonstration** `scripts/demo_version_vulnerable.sh` (trafic GÉNÉRÉ PAR NOUS) : serveur
du labo annonçant `@cyanheads/git-mcp-server` 2.1.4, puis 2.1.5 à la même adresse
(fiche réelle GHSA-3q26-f695-pp76, alias CVE-2025-53107, HIGH, corrigée en 2.1.5) :

| Score | Constat « accès sans authentification » | VERSION_VULNERABLE_CONNUE |
|---|---|---|
| A (code avant 9B.1, commit 26e8dc0) | porte CVE-2025-49596 (MCP Inspector) : fausse attribution | aucun |
| B | aucune CVE (exemple de la classe en description) | CVE-2025-53107, HAUTE, version 2.1.4 seulement ; rien pour 2.1.5 |

**Étiquettes CVE, mêmes données** (`constats avec CVE / constats présentés`) :

| Jeu | A | B |
|---|---|---|
| corpus de développement | 8/19 (CVE-2025-49596 : 5, CVE-2025-66414 : 3) | 0/19 |
| clients réels | 3/5 | 0/5 |
| test à l'aveugle | 3/10 | 0/10 |
| démonstration corrigée (journal enregistré avant 9B.1) | 2/6 | 0/6 |

Non-régression des constats (PCAP et Zeek) : identique (33 / 0 / 6). Limites : identité
déclarative et parfois fausse ; instantané daté du 2026-11-12 ; comparaison PyPI
approchée sans liste de versions (signalée) ; un serveur qui n'annonce pas son nom, ou
sous un nom ambigu, n'est jamais rattaché à une CVE (choix volontaire : pas de fausse
attribution) ; serveurs hors registre MCP non couverts.

### 9B.2 Fenêtre glissante entre les fragments en direct (objection 20)

En direct, chaque fragment de 5 s du http.log est désormais analysé AVEC les lignes
déjà lues des 60 dernières secondes (`scripts/fragment_glissant.py`, appelé par
`scripts/lib_demo_pipeline.sh`) ; un registre des alertes émises empêche toute
recopie. Banc `scripts/banc_rafale.sh` : rafale RÉELLE de 30 requêtes tools/list en
0,21 s vers la cible mcp-2026 (trafic GÉNÉRÉ PAR NOUS), capturée, passée dans Zeek,
puis rejouée en deux fragments de 15 lignes (seuil de la démo : 18 en 10 s).

| Score | FREQUENCE_ANORMALE | Lignes du journal | Uniques |
|---|---|---|---|
| A (fonction de la démo avant 9B.2, lue dans Git) | 0 | 60 | 60 |
| B (fenêtre glissante) | 1 (30 appels en 10 s) | 61 | 61 |

B contient exactement les 60 alertes de A, plus l'alerte de fréquence (vérifié ligne
à ligne) : le recouvrement ne recopie rien. En direct (démonstration de 5 minutes,
trafic GÉNÉRÉ PAR NOUS, 2026-11-12) : 30 lignes pour 30 événements uniques ; et
HOTES_MULTIPLES réapparaît (6 événements, preuves du constat REBINDING_CONFIRME),
absent de la démonstration de 30 minutes corrigée de M9.7, où chaque fragment était
analysé seul. Limites : la fenêtre (60 s) borne ce que
voient les règles sans fenêtre propre (HOTES_MULTIPLES) ; sur une capture ou un
journal complet (évaluations publiées), la limite ne s'appliquait déjà pas.

### 9B.3 Constats vers un SIEM : événements de transition, validés par wazuh-logtest

`analyzer/transitions_constats.py` compare les constats du passage à l'état du passage
précédent et n'écrit, EN AJOUT SEUL, que les transitions : CREATION, HAUSSE de
sévérité, CLOTURE (24 h sans nouvelle preuve, ou disparition). Règles du manager Wazuh
`rules/wazuh/mcp_rachidar_rules.xml` (décodeur JSON intégré, aucun décodeur maison).

Banc `scripts/valider_wazuh.sh` : événements RÉELS (démonstration corrigée de M9.7,
trafic GÉNÉRÉ PAR NOUS, et serveur tiers s20 de M9.6), un passage après chaque
événement brut (184 passages), puis un passage deux jours plus tard ; manager JETABLE
`wazuh/wazuh-manager:4.14.0`
(`sha256:d2387a8304391600154c7b8604b390c8b798ec1403b5f1f707703bafdb230f84`, déjà
présente sur la machine ; le conteneur Wazuh existant n'est pas touché), sans réseau,
sans indexeur ; mémoire du manager 384 Mo, 3,8 Go encore disponibles. Preuves :
`docs/wazuh_9b3/`.

- 16 transitions (7 créations, 2 hausses, 7 clôtures), 16 réponses de wazuh-logtest,
  16 règles conformes (CRITIQUE 100701 niveau 12, HAUTE 100702 niveau 10, MOYENNE
  100703 niveau 7, BASSE 100704 niveau 4, clôture 100705 niveau 3).
- Hausse RÉELLE sur s20 : accès sans authentification créé en BASSE (server/discover
  refusé en 400), puis MOYENNE (initialize accepté), puis HAUTE (tools/list accepté).
- Lignes que le SIEM aurait lues sur les 184 passages : A (instantané réécrit à chaque
  passage) 1 233 ; B (transitions seules) 10, plus 6 clôtures au passage final.
- Défauts de MON banc, corrigés avant publication : wazuh-logtest interrogé dès
  l'apparition de son socket, avant que l'analyseur réponde ; option `-q` muette ;
  une session par ligne, qui se fermait avant la réponse (seule la dernière était
  écrite). Les erreurs `dbsync` et `wdb` du journal de ce manager isolé (sans
  réseau ni base d'agents) n'affectent pas l'analyse des règles.
- Limites : le collecteur de fichiers de Wazuh (logcollector) n'a pas été mesuré ;
  le délai de clôture (24 h) est un choix, à valider en M13.7 ; l'événement porte
  encore les étiquettes CVE génériques des constats (corrigées en 9B.1).

### 9B.4 Lecture des refus 400/422 et 403 : SDK TypeScript officiels et serveur tiers

Bancs `scripts/banc_ordre_barrieres.sh` (cible `targets/ts-ordre-barrieres`, montée
comme la documentation officielle : `createMcpExpressApp` avec `allowedHosts`, puis
`requireBearerAuth` sur la route) et `scripts/banc_barrieres_tiers.sh` (serveur tiers
s03 de M9.6, relancé SANS réseau). Trafic GÉNÉRÉ PAR NOUS. Codes HTTP observés, sans
jeton sauf T1 et T2 :

| Serveur | C1 valide | C2 Host d'attaquant | C3 JSON illisible | C4 JSON non JSON-RPC | C5 version invalide | T1 avec jeton | T2 illisible avec jeton |
|---|---|---|---|---|---|---|---|
| SDK TypeScript v1 1.32.2, jeton exigé | 401 | 403 | 400 | 401 | 401 | 200 | 400 |
| SDK TypeScript v2 2.4.0 (express 2.0.2), jeton exigé | 401 | 403 | 400 | 401 | 401 | 200 | 400 |
| SDK Python 2.3.0 (cible protégée), jeton exigé | 401 | 401 | 401 | 401 | 401 | - | - |
| SDK TypeScript v1, SANS jeton exigé | 200 | 403 | 400 | 400 | 200 | - | - |
| SDK TypeScript v2, SANS jeton exigé | 200 | 403 | 400 | 400 | 200 | - | - |
| tiers s03 (@aventurevc/mcp-server 0.8.408), jeton exigé | 401 | 401 | 400 | 401 | 401 | - | - |

Lecture :
- Les SDK TypeScript (et s03, construit dessus) lisent le JSON AVANT le jeton : un
  corps ILLISIBLE reçoit 400 sans jeton. Notre sonde n'en tire aucun événement (pas
  de requête MCP lisible) : aucun faux constat (vérifié sur les captures).
- Toute requête MCP LISIBLE sans jeton reçoit 401 d'un serveur qui exige un jeton,
  dans les trois implémentations : la lecture « 400/422 sur une requête lisible = après
  les barrières » tient (sévérité BASSE maintenue).
- DÉFAUT trouvé : les SDK TypeScript refusent un Host inconnu par 403, avant le jeton,
  même sur un serveur OUVERT ; nous lisions ce 403 comme une preuve d'authentification.
  Score A : la seule tentative de rebinding vers un serveur TypeScript ouvert donne
  « SERVEUR_PROTEGE » (fausse assurance ; avec d'autres requêtes acceptées, le constat
  mentionnait à tort une « protection partielle »). Score B : AUTH_NON_CONCLUSIVE et
  alerte client TENTATIVE_REBINDING. Correction sans règle propre à un produit : un 403
  sur une requête qui est AUSSI une tentative de rebinding (même poste, port, serveur,
  instant) n'est plus un refus d'authentification ; un 401 le reste. 2 tests.
  Non-régression : correspondance PCAP et Zeek identique (33 / 0 / 6), corpus inchangé.
- Limites : une version de chaque SDK, un seul serveur tiers protégé (les neuf autres
  sont ouverts) ; d'autres langages (Go, Java, .NET...) non testés.

### 9B.5 Identité du serveur dans la clé d'un constat

Composantes relevées quand elles sont VISIBLES (événement de graphe IDENTITE_SERVEUR) :
nom et version annoncés (sonde PCAP : `result.serverInfo`, et
`result._meta["io.modelcontextprotocol/serverInfo"]` défini par la révision
2026-07-28, « SHOULD » sur chaque résultat, déclaratif et « not verified by the
protocol », spécification lue le 2026-11-12) ; empreinte de la liste d'outils (sonde
PCAP) ; empreinte du certificat (Zeek, `ssl.log`). Une composante qui change à la
même adresse ouvre une nouvelle « époque » : un constat par époque et une entrée
d'inventaire SERVEUR_REMPLACE. Un serveur à identité unique garde la clé et
l'identifiant d'avant.

Scénario `scripts/demo_serveur_remplace.sh` (trafic GÉNÉRÉ PAR NOUS) : serveur Python
officiel puis serveur TypeScript officiel v2 à la MÊME adresse, au MÊME port, sous le
MÊME nom ; client officiel ; preuves `docs/identite_9b5/`.

| Score | Constats | Outils rattachés | Identité |
|---|---|---|---|
| A (même graphe, sans identité) | 1 | `echo`, `lire_capteur` MÉLANGÉS | aucune |
| B (avec identité) | 2, plus 1 inventaire SERVEUR_REMPLACE | Python : `echo`, `lire_capteur` ; TypeScript : `echo` | `sentinel-target-mcp-2026` puis `sentinel-ts-barrieres-v2 1.0.0` |

- Certificat : visible en TLS 1.2 (empreinte relevée), INVISIBLE en TLS 1.3 (chiffré),
  mesuré sur la cible HTTPS du labo, même serveur, deux versions de TLS.
- Cas réel de M9.6 (s14 puis s25, 127.0.0.1:3000) : NON séparé, car s14 n'annonce
  aucune identité (son initialize échoue en 500, aucune liste d'outils). Le constat
  fusionné porte l'identité de s25 : l'identité affichée est « l'identité vue à cette
  adresse », pas celle de chaque événement.
- Non-régression avec le journal de graphe : corpus de développement, clients réels et
  test à l'aveugle, constats identiques capture par capture, 0 remplacement imaginaire.
- Première version corrigée avant publication : le serveur Python n'avait pas de nom
  relevé (identité de la révision 2026-07-28 dans `_meta`), et son époque recevait le
  nom du serveur suivant ; et le score A était d'abord calculé sans graphe (outils
  vides), injuste, refait avec le même graphe sans les identités.
- Limites : identité DÉCLARATIVE (un serveur malveillant peut annoncer celle d'un autre :
  inventaire seulement, aucune décision de sécurité) ; Zeek ne lit pas le corps des
  réponses (ni nom ni outils) ; deux composantes jamais vues ensemble ne se contredisent
  pas (un serveur sans identité visible reste confondu avec son successeur).

### 9B.6 Rebinding en HTTPS : nom TLS (SNI) inconnu vers un serveur déclaré

Nouvel événement REBINDING_SNI (règle commune `alertes_sni_rebinding`, mcp_common.py ;
nom lu dans le ClientHello par la sonde PCAP, dans ssl.log par Zeek). Serveur déclaré =
IP déclarée, ou nom déclaré déjà vu en SNI vers la même adresse. Constat : alerte
client TENTATIVE_REBINDING (MOYENNE), serveur sain.

| Données (trafic) | Sonde | Score A (avant 9B.6) | Score B |
|---|---|---|---|
| Capture HTTPS du point j de M9.7 (GÉNÉRÉE PAR NOUS : 2 poignées de main au nom de l'attaquant, 1 au nom légitime) | PCAP | 0 | 2 REBINDING_SNI, 1 alerte client |
| idem | Zeek | 0 | 2 REBINDING_SNI, 1 alerte client |
| Banc de M4.4 : CTU-Normal-32 (TIERS, 2017, échantillon de 133 Mo ; Zeek : 10 247 noms TLS, 1 739 distincts) | PCAP et Zeek | 0 | 0 |

Lecture honnête du banc tiers : 0 par construction, la règle ne visant que les serveurs
DÉCLARÉS (aucune adresse de CTU n'est la nôtre) ; elle mesure seulement l'absence
d'effet de bord. Le nom légitime ne déclenche rien (vérifié). Limites : exige une
politique ; un nom interne légitime non déclaré déclenche (faux positif de la famille
L08) ; un client qui n'envoie pas de SNI (connexion par adresse IP) n'est pas vu ;
ECH (ClientHello chiffré) le rendrait invisible.

### 9B.7 Formulation des alertes client

« client suspect » remplacé : TENTATIVE_REBINDING « poste à vérifier, souvent victime
d'une page piégée » (consigne) ; TENTATIVE_DESYNC « poste à vérifier (outil ou client
défectueux, ou page piégée passée par un rebinding) ». Écart volontaire pour la
désynchronisation : hors rebinding, une page web ne peut pas envoyer d'en-têtes Mcp-*
vers un autre site sans l'accord du serveur (en-têtes non « CORS-safelisted »,
spécification Fetch, https://fetch.spec.whatwg.org/, lue le 2026-11-12) ; dans un
rebinding, la requête est de même origine et la page peut tout envoyer. Code, règles
Sigma (titres et descriptions ; requêtes Wazuh inchangées, vérifié), fiches analyste,
document DPO ; un test interdit le retour de « suspect ».

## Mission 10 : sécurité de MCP-RachiDAR lui-même, scores A et B

### M10.0 Route /config de MCP Inspector

Vérifié en lecture seule, dans le labo, le 2026-11-13 (point 5 de la validation de la
9-bis) : 0.13.0 livre l'environnement sans jeton ; 0.14.1 répond 401 ; 2.15.0 (dernière
version publiée) répond 401 sur /api/config et ne sert à /config que la page de
l'application. Fuite couverte par la correction connue ; rien à divulguer.

### M10.3 Durcissement du déploiement

Grille `scripts/audit_deploiement.py`, LA MÊME pour les deux scores (25 critères : 9
sur Neo4j, 7 sur Zeek en direct, 4 sur les secrets, 5 sur le conteneur Neo4j en
marche). Score A : arbre du commit a1638f7 (git archive) et conteneur d'alors ; score
B : arbre durci et conteneur recréé sur le VRAI volume (745 nœuds, 738 relations
intacts, écriture vérifiée). Guide : docs/DURCISSEMENT_DEPLOIEMENT.md ; preuves :
docs/deploiement_m10/.

| Domaine | A | B |
|---|---|---|
| Neo4j (configuration) : non root, lecture seule, capacités, élévation, mémoire, processeur, processus, mot de passe sans repli, ports locaux | 3/9 | 9/9 |
| Zeek en direct : non root, capacités, élévation, lecture seule, mémoire, processus, code en lecture seule | 1/7 | 6/7 |
| Secrets : droits de .env, mot de passe différent de l'exemple, clé de session, aucun repli dans le code | 0/4 | 4/4 |
| Conteneur Neo4j en marche (docker inspect) | 0/5 | 5/5 |
| **Total** | **4/25** | **24/25** |

Critère rouge restant, publié tel quel : Zeek root (la capture est refusée à un compte
ordinaire, essai M10.3). La partie « en marche » du score A a été mesurée sur
l'ancien conteneur avant sa recréation ; le critère « aucun repli dans le code » a été
élargi au Python AVANT la mesure B et le score A remesuré (toujours rouge : trois
fichiers). Garde-fou CI : tests/test_audit_deploiement.py.

### M10.4 et M10.6 : déni de service et évasion par trafic malformé

Capture générée par nous (scripts/generer_pcap_dos.py) : deux corps de déni de
service pur, trois requêtes MCP piégées (deux réellement exécutées par le SDK
TypeScript 1.23.0 du labo), une requête MCP légitime. Score A : commit 04193a7.

| Sonde | A | B |
|---|---|---|
| PCAP | plantage (RecursionError) ; 0 requête MCP sur 4 détectée | 4 sur 4 |
| Zeek 9.0.0 + paquet | 4 sur 4 | 4 sur 4 |

Fuzzing (M10.4 ; campagne suivante plus bas) : douze défauts F1 à F12 corrigés, 16 tests de régression (15 échouent sur A) ;
campagne publiée (2026-12-09) : 180 000 cas sans défaut sur le code de v0.10-article, 18 cibles sur
18, 4 215 s pour la campagne complète puis 139 s de seconde passe.
Détail, méthode, statistiques par cible et limites : docs/FUZZING.md.

### M10.5 Chaîne d'approvisionnement

Grille `scripts/audit_chaine.py` : A (e75d7b3) **0/10**, B **10/10** ; vulnérabilités
connues uniques : A 4 dans 3 paquets, dont une atteinte par notre code (Flask,
CVE-2026-27205) ; B 0 dans l'outil, 2 acceptées et datées hors de l'outil. Détail,
limites et portée de la grille : docs/CHAINE_APPROVISIONNEMENT.md.

### M10.6 Auto-pentest du tableau de bord (premier volet) et M10.2

Banc `scripts/banc_autopentest.sh` (Neo4j JETABLE sans volume, une cible du labo,
tableau de bord de test sur 127.0.0.1), programme `scripts/autopentest.py`, LE MÊME pour
les deux scores. Score A : code d'avant le durcissement (commit 0bf9b5f, reconstitué par
git archive) ; score B : code durci (M10.2). Aucun navigateur : pour le XSS, le HTML de
la carte SOAR est reconstruit par Node.js avec le code exact du tableau de bord (attribut
injecté montré ; exécution non observée). Preuves : `docs/autopentest_m10/`.

| Essai | A | Correction (M10.2) | B |
|---|---|---|---|
| T1 lecture des constats et de l'inventaire sans authentification | VULNÉRABLE (200) | authentification obligatoire | PROTÉGÉ (401) |
| T2 action SOAR sans authentification | VULNÉRABLE | authentification et rôles | PROTÉGÉ (401) |
| T3 CSRF, formulaire classique d'une autre origine | protégé par accident (415 : corps non JSON) | jeton CSRF | PROTÉGÉ (401) |
| T4 CSRF, `text/plain` d'une autre origine | protégé par accident (415) | jeton CSRF | PROTÉGÉ (401) |
| T5 rebinding DNS vers le tableau de bord : lecture puis action | VULNÉRABLE (200, 200) | contrôle du Host | PROTÉGÉ (421, 421) |
| T6 XSS stockée : nom de paquet piégé d'un poste (osquery) | VULNÉRABLE (attribut `onmouseover` injecté) | plus aucun gestionnaire en ligne ; valeurs en attributs `data-*` échappés ; CSP sans script en ligne | PROTÉGÉ (guillemets échappés) |
| T7 injection Cypher par un nom d'outil piégé | protégé (requêtes paramétrées) | tests dédiés : les 16 fonctions de peuplement, valeurs piégées | PROTÉGÉ |
| T8 en-têtes de sécurité | VULNÉRABLE (aucun) | CSP stricte, cadrage interdit, nosniff, pas de référent | PROTÉGÉ |
| T9 entrée invalide (port non numérique) | VULNÉRABLE (500) | validation (400), messages génériques | PROTÉGÉ (400) |
| T10 une page piégée arrête un conteneur par le SOAR | VULNÉRABLE (conteneur arrêté) | Host, authentification, rôle administrateur, intermédiaire Docker limité | PROTÉGÉ (421, conteneur actif) |
| T11 script tiers sans empreinte d'intégrité | VULNÉRABLE (vis.js sur un CDN) | vis.js local, empreintes vérifiées | PROTÉGÉ |
| T12 CSRF avec la SESSION de la victime, sans jeton | VULNÉRABLE (200) | jeton CSRF | PROTÉGÉ (403) |
| **Total** | **9 vulnérables sur 12** | | **0 sur 12** |

TLS vérifié (certificat de labo, vérification active) : 200 en HTTPS, HSTS présent,
cookie `Secure; HttpOnly; SameSite=Strict`, HTTP clair refusé sur le port TLS.
Limites : un seul navigateur simulé (aucun réel) ; SameSite non testable sans
navigateur (T12 suppose le cookie envoyé, cas le plus défavorable) ; serveur de
développement de Flask ; verrouillage en mémoire.


## Remesures après l'audit (2026-12-11)

Score A : v0.10-article ; score B : code 23a946f. Trafic TIERS antérieur à MCP, avec la
politique du projet. Toute alerte y serait fausse.

| Capture | Paquets | PCAP : alertes A | PCAP : alertes B | Zeek : alertes B | Durée PCAP A (s) | Durée PCAP B (s) | Mémoire PCAP B (Mo) |
|---|---|---|---|---|---|---|---|
| CTU-Normal-23 | 440 240 | 0 | 0 | 0 | 130,7 | 145,3 | 173 |
| CTU-Normal-32 | 1 601 294 | non relancé | 0 | 0 | non relancé | 566,8 | 137 |

Aucun message ignoré par le filet de sécurité de la sonde. La sonde PCAP est devenue plus
lente : 11 % sur CTU-23 (une exécution), 4 % sur la capture amplifiée x100 (médiane de
trois). Prix de l'IPv6, des fragments et du typage des messages. Fuzzing : 210 000 cas
sans défaut sur 21 cibles, un défaut de plus (F15) corrigé (docs/FUZZING.md).
Campagne complète refaite le 2026-12-19 sur le code de f61781d : 26 cibles, 260 000 cas, aucun
défaut, 6 124 s sur machine partagée (docs/FUZZING.md).

Débit de Zeek : score A (publié) 210 à 220 Mb/s, score B environ 175 Mb/s (docs/PERFORMANCES.md,
rectificatif : journaux non écrits pendant les mesures A).

## Mission 11 : effet des corrections d'évasion sur du trafic TIERS (2026-12-16)

Mêmes captures, même politique. A : commit 36c4000. B : code du 2026-12-16 après les corrections
L1 à L20. C : B, plus la correction décrite ci-dessous, la fenêtre glissante et AUTORISATION_PARTAGEE.
Toute alerte est fausse par construction.

| Capture | PCAP A | PCAP B | PCAP C | Zeek B |
|---|---|---|---|---|
| CTU-Normal-23 (440 240 paquets) | 0 | 0 | 0 | 0 |
| CTU-Normal-32 (1 601 294 paquets) | 0 (mesure du 2026-12-11) | **4** | 0 | 0 |

Les 4 fausses alertes de B (EVASION_SUSPECTE, MOYENNE) viennent d'un poste Windows qui répète un octet
nul déjà reçu pour garder ses connexions ouvertes (maintien TCP). Ces connexions allaient vers un site
web ordinaire, sans rapport avec le protocole MCP. La règle a été corrigée APRÈS avoir vu ces données : le
0 de C montre que le défaut est corrigé, pas que la règle ne se trompera jamais ailleurs. Une capture
tierce jamais utilisée serait nécessaire pour l'affirmer.

Durées de la sonde PCAP sur CTU-Normal-23, deux exécutions : A 146,4 et 136,7 s ; B 157,2 et 145,9 s,
soit environ 7 % de plus. Mémoire : A 177 Mo, B 147 Mo. La durée de C (159,8 s) n'est pas comparable :
d'autres programmes tournaient.

Zeek sur CTU-Normal-32, trois tours dans un ordre différent, médianes : sans notre paquet 39,4 s, A 38,8 s,
B 40,4 s ; étendue de 37,4 à 53,9 s, toutes versions confondues. Le premier tour a pu être perturbé par des
tests lancés en même temps. Aucun surcoût ne se distingue du bruit ; le débit publié (environ 175 Mb/s) tient.

### Volumes recalculés sur le code courant (2026-12-16, pour l'article)

`scripts/volume_constats.py` (sonde PCAP) et la démonstration de 30 minutes : mêmes nombres qu'en M9.7,
sauf le test à l'aveugle, **18 événements et 9 éléments présentés, au lieu de 19 et 10**. L'écart date du
commit 4bba33f (2026-12-11, constat 3 de l'audit) et n'avait pas été reporté ici. L'événement disparu était une
FAUSSE alerte : SERVEUR_NON_DECLARE sur 172.20.10.21:6300, serveur pourtant déclaré, parce que l'attaquant avait
changé l'en-tête Host. L'alerte attendue de ce scénario (REBINDING_DNS) est toujours levée. Le tableau de M9.7
garde sa mesure d'origine. `scripts/correspondance_constats.py` : 33 signalés, 0 perdu, 6 reclassés, PCAP et Zeek.
Serveurs tiers et parcours OAuth sans politique, rejoués sur les captures de M9.6 et M9.7 (PCAP) : mêmes
constats avec le code ef6f6d5 et le code courant. Non rejoué : parcours OAuth avec le serveur déclaré.
