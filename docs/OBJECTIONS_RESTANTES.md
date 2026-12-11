# Objections restantes (M7.7, mises à jour en mission 7-bis, 8 et 9)

Écrit dans la posture d'un relecteur hostile de conférence de sécurité (IEEE S&P,
USENIX Security). But : lister ce qu'un relecteur reprocherait ENCORE, sans se
donner le beau rôle. Chaque objection porte :

- une **gravité** pour une publication : MAJEURE (peut faire rejeter l'article),
  IMPORTANTE (doit être traitée ou discutée en détail), MODÉRÉE (à mentionner) ;
- un **statut** : TRAITABLE MAINTENANT, TRAITABLE PLUS TARD (travail
  identifié), LIMITE DÉFINITIVE de l'approche, et, depuis la mission 7-bis,
  TRAITÉE EN PARTIE ou TRAITÉE quand c'est le cas.

Classées par gravité décroissante. Le texte M7.7 de chaque objection est
conservé ; la mise à jour 7-bis est ajoutée en dessous, sans réécrire l'histoire.

## 1. Tout repose sur du trafic en clair ; le vrai MCP sera souvent en TLS
Gravité : MAJEURE. Statut : LIMITE DÉFINITIVE (de l'approche passive sans
déchiffrement). Sans point de terminaison ou de déchiffrement TLS, la sonde ne
voit ni en-têtes ni corps, donc aucune des règles de contenu ne s'applique. Un
déploiement réel de MCP en HTTPS rend l'outil muet sur le contenu. On l'assume
(docs/MODELE_DE_MENACE.md), mais un relecteur dira à juste titre que cela borne
fortement la portée pratique. Ce qui reste visible en TLS (adresses, ports,
volumes, SNI) n'est pas exploité ici.

Mise à jour 7-bis : inchangée.

Mise à jour mission 8 (M8.2), statut : LIMITE PARTIELLE pour la révision
2026-07-28 derrière un proxy inverse ; reste LIMITE DÉFINITIVE pour une sonde
réseau seule et pour l'époque héritée. Mesuré : devant le proxy, Zeek ne voit
qu'un `ssl.log` et aucune sonde réseau ne lève d'alerte MCP. Le journal du proxy
(nouvelle sonde `analyzer/proxy_parser.py`, en-têtes `Mcp-*` et présence de
l'authentification, sans le corps) est juste sur 5 des 6 scénarios 2026-07-28 et
seul à voir le rebinding ; il est trompé par la désynchronisation (il croit
l'en-tête) et aveugle à l'époque héritée (méthode dans le corps). La condition
reste forte : il faut contrôler le point de terminaison TLS (docs/EVALUATION.md
partie 6, docs/DEPLOIEMENT_PROXY.md).

Mise à jour mission 9 (M9.1) : atténuée pour l'EXISTENCE du serveur. Sans
proxy, un serveur MCP en HTTPS est désormais identifié par la sonde active
(`MCP_PROTEGE` ou `MCP_CONFIRME`, mesuré sur une cible du SDK officiel), mais
son USAGE (appelants, outils, exploitation) reste invisible en TLS sans point de
terminaison. Statut inchangé pour le contenu (docs/SONDE_ACTIVE.md).

## 2. Validation fonctionnelle, pas statistique
Gravité : MAJEURE. Statut : TRAITABLE PLUS TARD. Le corpus est petit (48 flux
étiquetés) et choisi par nous. Il n'y a ni taux de faux positifs/négatifs sur un
grand jeu, ni courbe ROC, ni intervalle de confiance. Les « 48/48 » disent que
la logique est correcte sur CES cas, pas qu'elle généralise statistiquement. Il
faudrait un corpus de plusieurs ordres de grandeur plus grand, idéalement de
terrain, pour une vraie mesure de performance.

Mise à jour 7-bis : le tableau VP/FP/FN par outil et par cible (65 types
attendus, docs/COMPARAISON.md) rend la comparaison chiffrée, mais sur le MÊME
petit corpus. L'objection reste entière.

## 3. Hypothèse de placement forte
Gravité : MAJEURE. Statut : LIMITE DÉFINITIVE (pour une sonde réseau). L'outil
ne voit que le trafic miroité vers lui. Un serveur MCP en transport local
(stdio, socket Unix, loopback), ou sur un segment non observé, échappe à toute
sonde réseau. Beaucoup d'usages MCP réels sont justement en stdio local (client
et serveur sur la même machine) : pour ceux-là, l'approche réseau est
structurellement aveugle.

Mise à jour 7-bis : aggravée par un constat mesuré. Même sur un segment
observé, un serveur qui ne reçoit AUCUN trafic est invisible au passif (0 %),
alors qu'un scanner actif qui connaît son adresse le voit (61 % au pas T en
simulation ; deux serveurs fantômes vus par l'actif seul dans l'exécution
réelle, docs/EXP_EPHEMERITE.md).

Mise à jour mission 9 (M9.1) : l'aggravation de 7-bis est TRAITÉE EN PARTIE
pour les serveurs réseau inactifs : la sonde active, en balayage des plages
déclarées, retrouve un serveur sans aucun trafic. Limite mesurée : un serveur
non protégé qui filtre le Host reste INDETERMINE sans nom connu. Le transport
local (stdio, loopback) reste hors de portée de toute sonde réseau (M9.3 : agent
sur poste).

Mise à jour mission 9 (M9.3) : pour les postes GÉRÉS, le transport local est
désormais couvert par un agent (osquery) : configurations, serveurs stdio,
serveurs HTTP locaux et exposition au réseau, mesurés sur un poste simulé.
Reste hors de portée : l'appareil non géré, et le contenu des échanges stdio.

## 4. Le trafic 2026-07-28 n'a pas de vrai client
Gravité : IMPORTANTE. Statut M7.7 : TRAITABLE PLUS TARD. Aucun SDK publié ne
négocie encore la révision 2026-07-28 (constat M5.5) ; les scénarios de cette
révision sont donc forgés par nous. La détection de cette révision n'est pas
validée contre un vrai client, faute de vrai client existant. À refaire quand un
SDK conforme sortira.

Mise à jour 7-bis, statut : TRAITÉE EN PARTIE. **La prémisse M7.7 était
fausse** : le constat M5.5 ne valait que pour le SDK TypeScript 2.4.0. [RECTIFIÉ le 2026-12-11 : faux aussi pour TypeScript, voir docs/CONFORMITE.md.] Le SDK
Python `mcp` 2.3.0 négocie 2026-07-28 par son API haut niveau `mcp.Client`
(mode auto, sonde `server/discover`). Du vrai trafic 2026-07-28 a été capturé et
correctement détecté par les deux sondes (corpus v1.5, EVALUATION partie 4).
Reste : une seule implémentation cliente ; flux d'ATTAQUE 2026 (désynchronisation)
toujours forgés, comme tous les flux d'attaque.

## 5. Généralisation des règles à des implémentations inconnues
Gravité : IMPORTANTE. Statut : TRAITABLE PLUS TARD. Les règles sont tirées d'une
poignée de CVE et de produits connus. Une implémentation MCP légitime qui
s'authentifierait par un en-tête non standard (que la règle AUTH_ABSENTE ne
reconnaît pas) produirait un FAUX positif ; un serveur qui exposerait son
inventaire par un mécanisme non prévu produirait un faux négatif. On n'a pas de
preuve de robustesse sur la diversité réelle des serveurs MCP du monde.

Mise à jour 7-bis : inchangée.

Mise à jour mission 9 (M9.6) : TRAITÉE EN PARTIE. Dix serveurs MCP écrits par
d'autres, pris dans le registre officiel (licences vérifiées), pilotés par le
client officiel : 10 sur 10 reconnus par PCAP et Zeek, inventaire des outils
complet (docs/SERVEURS_TIERS.md). Ils ont révélé deux défauts de nos sondes,
corrigés (résultat par flux TCP au lieu de par requête ; sonde active qui
concluait sur le premier chemin). Reste : trafic généré par nous, un seul
client, échantillon biaisé vers les serveurs simples à lancer.

## 6. L'expérience d'éphémérité est une simulation
Gravité : IMPORTANTE. Statut M7.7 : TRAITABLE PLUS TARD. M7.3 modélise les deux
paradigmes de collecte ; il ne mesure pas de vrais serveurs éphémères réseau. Le
résultat (le passif continu domine le scan actif périodique) est une
conséquence du modèle, ancrée sur un seul chiffre de terrain (41,6 % sous 3
jours, arXiv:2608.00150) et une distribution que nous choisissons. Une
démonstration sur de vrais serveurs à durée de vie contrôlée renforcerait
l'argument.

Mise à jour 7-bis, statut : TRAITÉE EN PARTIE. Hypothèse écrite explicitement ;
analyse de sensibilité au trafic (le passif ne domine que si un serveur reçoit
plus d'environ 1 à 2 requêtes par vie moyenne) ; exécution réelle avec de vrais
conteneurs, accord serveur par serveur 8/8 (actif) et 7/8 (passif, 8/8 une fois
le délai de démarrage pris en compte). Reste : une seule exécution, 8 serveurs,
un seul type de serveur ; graine choisie pour la contrainte machine ; scanner
actif de la validation écrit par nous (même principe que snyk-agent-scan) ; la
distribution des durées de vie reste un choix de modélisation.

Mise à jour mission 9 (M9.5) : troisième détecteur, l'hybride, ajouté en
simulation et calculé sur le passage réel. Il domine à tout niveau de trafic ;
le fantôme reste couvert seulement par la composante active (61,3 % au pas T).
Statut inchangé : la simulation reste une simulation (une seule exécution
réelle, graine choisie pour couvrir les cas).

## 7. Le test à l'aveugle a été rédigé par une IA du même type que le développeur
Gravité : IMPORTANTE. Statut : TRAITABLE PLUS TARD (déjà divulgué).
L'indépendance est procédurale, pas humaine (docs/EVALUATION.md partie 1). Un
relecteur voudra un jeu rédigé et étiqueté par un humain tiers, idéalement à
l'aveugle du code. C'est du travail futur assumé, pas une correction
cosmétique.

Mise à jour 7-bis : inchangée.

Mise à jour mission 8 (M8.3) : kit prêt, `docs/KIT_TEST_HUMAIN.md` (consignes
pour un volontaire qui ne connaît pas le code, même cadre que l'agent aveugle,
modèle CSV, procédure de mesure identique à M5.1). Le jeu humain lui-même reste à
réaliser : statut inchangé tant que le volontaire n'a pas rendu ses scénarios.

## 8. La sonde Zeek reste évadable par déformation applicative
Gravité : IMPORTANTE. Statut M7.7 : TRAITABLE PLUS TARD (côté paquet).
unicode-method et dup-method-key évadent la sonde Zeek (comparaison littérale du
nom de méthode), big-body l'évade (fenêtre de corps). On s'appuie sur l'UNION
avec la sonde PCAP pour couvrir ces cas (M7.4), mais si un déploiement n'utilise
QUE Zeek (le cas du continu à grande échelle), ces évasions passent. Durcir le
paquet Zeek (décodage `\u`, déduplication de clés, fenêtre plus large) reste à
faire.

Mise à jour 7-bis, statut : TRAITÉE EN PARTIE. Paquet Zeek corrigé (décodage
`\/` et `\u00XX`, clé du niveau racine que le serveur exécute) : Zeek seul passe
de 5/10, 5/10, 7/10 à 8/10 évasions détectées sur `tools/list`, `tools/call` et
la désynchronisation (docs/BANC_EVASION.md). Reste une LIMITE DÉFINITIVE : la
méthode placée au-delà de la fenêtre de corps (big-body, et la variante
big-body-params, ACCEPTÉE par le serveur), car la fenêtre est bornée par
conception.

## 9. L'argument « union des deux sondes » suppose les deux déployées
Gravité : MODÉRÉE. Statut M7.7 : TRAITABLE MAINTENANT (clarification). La
couverture complète des évasions (M7.4) vient de l'union PCAP + Zeek. Or le
déploiement continu réaliste, c'est Zeek seul (la sonde PCAP est pour l'enquête
hors-ligne). Il faut être clair : en continu, on a les angles morts de Zeek ; la
sonde PCAP les comble lors d'une enquête ciblée, pas en temps réel. À énoncer
explicitement dans l'article.

Mise à jour 7-bis, statut : TRAITÉE. La formulation est corrigée partout (README,
BANC_EVASION, EVALUATION, ANATOMIE) : l'union ne vaut que si les deux sondes
voient le même trafic. Reste à l'écrire dans ce sens dans l'article.

## 10. REBINDING_DNS dépend de la complétude de la politique
Gravité : MODÉRÉE. Statut : LIMITE (inhérente à l'approche par politique). Sans
politique, tout nom DNS interne légitime déclenche REBINDING_DNS (vu en M7.1). La
valeur de l'outil dépend donc de la qualité de la politique déclarée ; une
politique incomplète produit du bruit, une politique trop laxiste masque des
attaques. On déplace une partie du problème vers la configuration.

Mise à jour 7-bis : chiffrée. Sans politique, 14 alertes REBINDING_DNS sur 4
sessions de vrais clients sont des faux positifs, toutes supprimées par la
politique (EVALUATION partie 4).

Mise à jour M9.7 : revue dans le scénario OAuth (client officiel, serveur protégé
joint par un nom court sans point) : sans politique, ou avec le serveur absent
de la politique, REBINDING_DNS (faux positif L08) et SERVEUR_NON_DECLARE
apparaissent ; serveur déclaré : zéro alerte. Atténuation : guide de bout en bout
docs/ECRIRE_SA_POLITIQUE.md (entreprise fictive, fichier d'exemple testé,
tableau des alertes qui fonctionnent avec et sans politique). L'objection reste
une limite de l'approche.

## 11. Pas de comparaison aux outils commerciaux
Gravité : MODÉRÉE. Statut : TRAITABLE PLUS TARD. La comparaison (M7.2) se limite
à Suricata/ET Open, Zeek nu et un scanner open source. On ne se compare pas aux
solutions commerciales de sécurité des agents/MCP qui émergent. Un relecteur
voudra savoir ce que l'outil apporte FACE à elles, pas seulement face à des
briques génériques.

Mise à jour 7-bis : comparaison chiffrée par outil et par cible. Le volet
d'analyse de snyk-agent-scan exige un compte et un service en ligne : non
exécuté (règle « tout reste local »), seulement décrit. L'objection demeure.

## 12. Les choix de sévérité ne sont pas validés empiriquement
Gravité : MODÉRÉE. Statut : TRAITABLE PLUS TARD. La table de sévérité
(docs/SEVERITE.md) et des choix comme « INCONNU vaut la gravité pleine » sont
des jugements d'ingénierie, pas le résultat d'une étude auprès d'analystes SOC.
Leur pertinence opérationnelle (réduction réelle de la charge d'alerte,
priorisation utile) n'est pas mesurée.

Mise à jour 7-bis : inchangée.

Mise à jour M9.7 : la présentation est refondue (constats par serveur et
problème, principe en trois cas, docs/SEVERITE.md section M9.7) et la réduction
du VOLUME présenté est mesurée (docs/EVALUATION.md, M9.7). La pertinence reste
NON validée par des analystes (M13.7) ; deux choix nouveaux s'ajoutent : 400/422
lus comme « après les barrières » (vérifié pour le SDK Python seulement) et
gravité BASSE pour une requête sans jeton traitée en erreur.

## 13. Un seul matériel, ancien, pour le débit
Gravité : MODÉRÉE. Statut : TRAITABLE PLUS TARD. Les débits
(docs/PERFORMANCES.md) sont des bornes basses sur un i5 de 2014, machine
partagée, variabilité d'environ 30 %. Ils ne garantissent pas la tenue sur un
lien d'entreprise chargé ; il faudrait un banc dédié et des liens 10/40 Gb/s
pour une affirmation de passage à l'échelle.

Mise à jour 7-bis : aggravée. Le paquet Zeek a changé (v0.9.3) et son débit
n'a PAS été remesuré. Le parcours coûteux n'est déclenché qu'en présence de deux
clés `method` (aucune des 67 requêtes du corpus), mais ce n'est pas une mesure.

Mise à jour mission 8 (M8.1) : le débit du paquet corrigé est remesuré sur le
jeu CTU complet, même protocole que M6.1 : environ 210 à 220 Mb/s (corrigé à 175
le 2026-12-11) avec et sans paquet, surcoût non mesurable (docs/PERFORMANCES.md). L'aggravation de 7-bis est
levée ; l'objection d'origine (un seul matériel, ancien, partagé) demeure.

## 14. La sonde active élargit la surface d'attaque et peut masquer un attaquant
Gravité : MODÉRÉE. Statut : TRAITÉE EN PARTIE (M9.1). Une sonde qui ENVOIE des
requêtes peut devenir un scanner si elle est mal réglée, ou servir de relais
(SSRF) si elle suit des URL fournies par un serveur hostile. Garde-fous en place
et testés : désactivée par défaut, plages, débit, plafond, journal, lecture
bornée, URL de métadonnées suivie seulement vers la cible elle-même. Reste
ouvert : les sondes passives n'écartent plus que les échanges qui correspondent
au journal de la sonde (adresse ET port source, cible, instant ; décision du
superviseur, mesuré : 12 alertes sans filtre, 0 avec, usurpation d'adresse
détectée). Restent un attaquant installé SUR la machine de la sonde, ou qui
reprend exactement le port et l'instant d'une requête journalisée, et
l'intégrité du journal (mission 10). Cadre juridique d'un sondage actif hors laboratoire :
NON VÉRIFIÉ par un juriste.

## 15. Le registre MCP est à publication ouverte : empoisonnement et noms génériques
Gravité : MODÉRÉE. Statut : OUVERTE (posture pentesteur, mission 9). N'importe
qui peut publier dans le registre un serveur dont l'URL distante est celle d'un
domaine très fréquenté ; MCP-RachiDAR signalerait alors chaque visite de ce
domaine. Constaté dans l'instantané du 2026-11-09 : `huggingface.co` (site visité
quotidiennement par les développeurs) y figure comme point d'accès MCP ; 74 % des
noms indexés sont génériques ; certains hôtes servent des milliers d'entrées.
Mesuré : 1 faux positif sur 4 878 noms tiers. Atténuation en place : sévérité
BASSE pour un nom générique, liste blanche. Plan (choix à faire valider, plusieurs
options défendables) : ignorer les domaines nus génériques, ou une liste de
domaines populaires, ou regrouper les alertes par nom et par jour.

## 16. Faux positifs du registre mesurés sur du trafic de 2017
Gravité : MODÉRÉE. Statut : OUVERTE (posture relecteur, mission 9). Le trafic
tiers CTU date de 2017 : beaucoup de noms du registre (sous-domaines récents
d'hébergeurs) n'existaient pas encore, et les usages ont changé. Le taux mesuré
(1 sur 4 878) est donc probablement une SOUS-estimation. Plan : refaire la mesure
sur du trafic récent recueilli avec consentement (docs/PROTOCOLE_TRAFIC_CONSENTI.md).

## 17. Les nouvelles sources touchent davantage aux personnes
Gravité : MODÉRÉE. Statut : TRAITÉE EN PARTIE (posture juriste ou DPO, mission 9).
L'agent de poste voit des noms d'utilisateur et des lignes de commande ; les noms
publics révèlent quels services d'IA chaque salarié utilise. Minimisation en
place et inventaire écrit (docs/DONNEES_PERSONNELLES.md). Reste : analyse d'impact,
information des salariés, durées de conservation, relecture par un juriste (NON
VÉRIFIÉ).

## 18. Cinq sources, mais une seule restitution qui les ignore
Gravité : MODÉRÉE. Statut : TRAITÉE EN PARTIE (posture analyste SOC de niveau 1,
mission 9). Les sorties de la mission 9 (sonde active, poste, registre, fusion)
arrivent dans Neo4j mais le tableau de bord ne les affiche pas encore. Fait :
fiches réflexes (docs/FICHES_ANALYSTE.md). Reste : afficher sources, confiance et
corroboration dans le tableau de bord (mission dédiée à l'ergonomie).

## 19. Regrouper en constats peut faire perdre une détection
Gravité : MODÉRÉE. Statut : LIMITE ASSUMÉE (décision du superviseur, 2026-11-12 :
aucune règle propre à un produit, pas de détection du texte « Session not found »).
9B.1 : MCP Inspector 0.13.0 ne révèle sa version par AUCUN canal générique (pas
d'identité MCP, son initialize répond 500 ; pas d'en-tête de version ; /health et
/config sans version, vérifié sur la cible du labo le 2026-11-13) : la détection par
version vulnérable connue ne le rattrape pas ; la perte reste documentée. Texte
d'origine (M9.7) :
Le principe « seule une faiblesse CONFIRMÉE fait un constat serveur » rend non
conclusifs les codes 404, 405 et 5xx. Mesuré sur le corpus : 33 flux porteurs
d'un vrai problème restent signalés, aucun flux n'est perdu au sens des
événements, mais les 3 flux du proxy MCP Inspector 0.13.0 VULNÉRABLE
(CVE-2025-49596), qui répond « 404 Session not found » sans exiger de jeton,
passent d'une alerte HAUTE à un simple inventaire. Le distinguer d'un 404
« chemin inconnu » exige de lire le texte propre à ce produit (surapprentissage
sur un cas de développement). Les événements bruts restent dans le journal.
Deuxième risque : un constat qui regroupe N événements n'en montre qu'un
échantillon (20) ; le détail reste dans le journal brut. Troisième risque, mesuré
(M9.6, s14 et s25 sur 127.0.0.1:3000) : un constat est identifié par (adresse,
port) ; deux serveurs différents qui se succèdent au même point d'accès sont
confondus. Piste : ajouter l'identité annoncée par le serveur (serverInfo) à la
clé quand elle est visible.

## 20. En direct, les règles sur plusieurs requêtes ne voient que 5 secondes
Gravité : MODÉRÉE. Statut : TRAITÉE (9B.2, décision 2 du superviseur) : fenêtre
glissante de 60 s entre fragments, rafale coupée détectée (A 0, B 1), aucune
recopie. Reste : HOTES_MULTIPLES limité à 60 s en direct. Texte d'origine (M9.7) : La démo en continu analyse le http.log par fragments de 5 s (lecture
incrémentale, M6.7.1). Les règles qui comparent plusieurs requêtes
(FREQUENCE_ANORMALE, HOTES_MULTIPLES) ne voient donc qu'un fragment : une rafale
coupée par une frontière peut passer sous le seuil. Mesuré pour HOTES_MULTIPLES :
présent ou absent selon le hasard du découpage (runs du 2026-11-10 et du
2026-11-12). Sur une capture ou un journal complet (évaluations publiées), la
limite ne s'applique pas. Plan : fenêtre glissante conservée entre fragments
(état par couple poste et serveur), puis mesure A/B avec une rafale volontaire.

## 21. Un constat est un ÉTAT, un SIEM lit des ÉVÉNEMENTS
Gravité : MODÉRÉE. Statut : TRAITÉE (9B.3, décision 3 du superviseur) : journal
d'événements en AJOUT SEUL (création, hausse, clôture), règles du manager Wazuh
validées par wazuh-logtest (16 événements, 16 bonnes règles). Reste : la lecture
du fichier par le collecteur de Wazuh (logcollector) n'a pas été mesurée (manager
seul, sans agent). Texte d'origine (M9.7) : Le pipeline
VIDE puis réécrit `logs/mcp-rachidar-constats.log` à chaque passage
(scripts/run_pipeline.sh). Un collecteur qui suit la fin d'un fichier (Wazuh)
pourrait relire tous les constats à chaque passage (doublons) ou en manquer
après la troncature : comportement NON VÉRIFIÉ (les conteneurs Wazuh de la
machine ne doivent pas être touchés). Plan : émettre un événement de constat à
sa CRÉATION et à chaque HAUSSE de sévérité (journal de transitions en ajout
seul), puis le vérifier sur une instance Wazuh jetable (mission 11 ou 13).

## 22. Portée des mesures de M9.7
Gravité : MODÉRÉE. Statut : LIMITE (posture relecteur). La baisse du volume
présenté (corpus 74 -> 19, démo 179 -> 6) est mesurée sur du trafic GÉNÉRÉ PAR
NOUS, avec un principe qui encode notre propre jugement, et une non-régression
vérifiée sur un corpus que nous avons construit (objection 7). Elle ne
démontre PAS une baisse de la fatigue des analystes (M13.7). Le parcours OAuth
testé est celui des identifiants client (client_credentials) ; le parcours par
code d'autorisation avec navigateur (PKCE) n'est pas testé (règle « aucun
navigateur »), même si sa première étape (requête sans jeton, 401) est identique.

## 23. Fausse accusation d'un poste
Gravité : FAIBLE à MODÉRÉE. Statut : OUVERTE (posture pentesteur, M9.7). Une
alerte client (TENTATIVE_REBINDING, TENTATIVE_DESYNC) est rattachée à l'adresse
SOURCE de la requête. Quelqu'un qui peut émettre depuis l'adresse d'un autre
poste (usurpation sur le même réseau local, NAT partagé) fait accuser ce poste.
Atténuation écrite : les fiches présentent le poste comme probable victime et
interdisent de conclure sur cette seule alerte (docs/FICHES_ANALYSTE.md,
docs/DONNEES_PERSONNELLES.md). Plan : corréler l'adresse au poste par une autre
source (agent de poste, baux DHCP) avant toute action.

## 24. Étiquettes CVE de produit sur des constats génériques
Gravité : MODÉRÉE. Statut : TRAITÉE (9B.1, décisions 1 et 4) : plus aucune CVE sur
un événement, un constat générique, une règle Sigma ou un nœud Neo4j sans produit
identifié (score A : 16 constats étiquetés à tort sur corpus, clients réels, aveugle
et démo ; score B : 0) ; CVE citées comme « exemple de la classe » ; une CVE n'est
posée que par VERSION_VULNERABLE_CONNUE (produit ET version identifiés, extrait OSV).
Texte d'origine (M9.7) : Hérité depuis 2026-09 et recopié en M9.7 : les règles Sigma
génériques portent `cve.2025-49596` (MCP Inspector) pour tout accès sans
authentification, `cve.2026-49257` (mcp-pinot) pour toute exposition d'outils,
`cve.2025-66414` (SDK TypeScript) pour tout rebinding ; le nœud Neo4j d'un serveur
sans authentification reçoit `vulnerabilites = ["CVE-2025-49596"]` quel que soit
son produit (vérifié sur 172.20.10.42:6401, M9.7). Les CVE sont réelles et
vérifiées (docs/REFERENCES.md), mais l'étiquette laisse croire que chaque alerte
EST cette CVE. Options : garder les CVE comme « exemple de la classe » dans la
description seulement ; ou ne les poser que si le produit est identifié.

## 25. Portée des mesures de la mission 9-bis
Gravité : MODÉRÉE. Statut : LIMITE (posture relecteur, 9-bis). L'identification d'un
produit par son nom annoncé repose sur 8 identités réelles (M9.6) ; la détection d'une
version vulnérable n'est montrée que par une démonstration CONTRÔLÉE (un serveur du
labo qui annonce l'identité d'un vrai paquet), aucun serveur réellement vulnérable
n'ayant été observé ; l'ordre des barrières n'est mesuré que sur une version de chaque
SDK (Python 2.3.0, TypeScript 1.32.2 et 2.4.0) et un serveur tiers protégé ; la fenêtre
glissante (60 s) et le délai de clôture (24 h) sont des choix. Plan : identités et
versions de serveurs réels en plus grand nombre (M14, corpus agrandi), validation des
délais avec des analystes (M13.7).

## 26. L'identité d'un serveur est déclarative et peut mentir
Gravité : MODÉRÉE. Statut : LIMITE (posture pentesteur, 9-bis). Mesuré : 2 serveurs
tiers sur 8 annoncent une version différente du paquet installé, sans malveillance. Un
serveur malveillant peut annoncer n'importe quel nom ou version : fausse alerte de
version vulnérable, vraie vulnérabilité masquée, constats éclatés (docs/MODELE_DE_MENACE.md).
Parade : identité jamais utilisée pour une décision de sécurité, constat qui demande de
confirmer la version installée. Plan : recouper avec l'inventaire du poste (osquery,
M9.3 : version du paquet réellement installé) dans la fusion (M9.5).

## Synthèse pour l'article

L'objection 3 reste une LIMITE DÉFINITIVE de toute sonde réseau passive ;
l'objection 1 devient une LIMITE PARTIELLE (atténuée pour la révision 2026-07-28
derrière un proxy inverse, mission 8), et doit toujours être énoncée en tête.
Bilan après la mission 8 : objection 9 TRAITÉE ; objections 4, 6 et 8 TRAITÉES EN
PARTIE ; objection 1 atténuée (limite partielle) ; objection 3 aggravée par une
mesure (serveurs sans trafic invisibles) ; l'aggravation de l'objection 13 (débit
non remesuré) est levée ; objection 7 outillée (kit) mais non résolue. Les
objections 2, 5, 7, 11, 12 et 13 restent du travail futur honnête. Aucune n'est
traitée par un artifice de rédaction : elles vivent noir sur blanc dans les
documents cités.

Bilan après la mission 9 : objection 3 TRAITÉE EN PARTIE (serveurs inactifs par la
sonde active, transport local par l'agent de poste, sur postes gérés) ;
objection 1 atténuée pour l'EXISTENCE des serveurs HTTPS (sonde active), pas pour
leur usage ; objection 5 traitée en partie par dix serveurs tiers (M9.6, 39 essais, 10 serveurs, docs/SERVEURS_TIERS.md) ;
objections 14 à 18 nouvelles, issues des quatre postures de la règle 10.
M9.7 : objection 10 atténuée par le guide de politique ; objection 12 mise à
jour (volume mesuré, pertinence non validée) ; objection 19 nouvelle (perte de
l'Inspector vulnérable par le principe des constats) ; objection 20 nouvelle
(règles sur plusieurs requêtes limitées à 5 s en direct). Quatre postures de
M9.7 : fiches analyste et document DPO mis à jour pour les constats (traité) ;
objections 21 à 24 nouvelles (SIEM et état, portée des mesures, fausse
accusation d'un poste, étiquettes CVE).

Bilan après la mission 9-bis : objections 20 (fenêtre glissante), 21 (événements SIEM)
et 24 (étiquettes CVE) TRAITÉES ; 19 devenue LIMITE ASSUMÉE (décision du superviseur ;
MCP Inspector 0.13.0 ne révèle pas sa version) ; 25 et 26 nouvelles (portée des
mesures ; identité déclarative). Quatre postures de la 9-bis : fiches analyste et
document DPO complétés (traité) ; menaces contre l'outil complétées dans
docs/MODELE_DE_MENACE.md.
