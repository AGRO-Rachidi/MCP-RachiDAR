# Modèle de menace (M7.5)

Ce document dit QUI on défend, CONTRE qui, avec QUELLES hypothèses, et surtout
OÙ la sonde doit être placée pour voir quelque chose. Un relecteur jugera l'outil
sur ces hypothèses autant que sur les règles.

## Biens à protéger

- Les serveurs MCP internes et les données/outils qu'ils exposent (exécution de
  requêtes, lecture de fichiers, appels système selon l'outil).
- L'intégrité du périmètre : savoir QUELS serveurs MCP tournent, déclarés ou
  non, est en soi un bien (inventaire, gouvernance). Un serveur MCP non déclaré
  est un angle mort organisationnel avant d'être une vulnérabilité.

## Attaquants et capacités supposées

On distingue trois profils, par capacité croissante :

1. **Développeur ou agent interne imprudent (non malveillant).** Déploie un
   serveur MCP sans authentification, négocie une version obsolète, expose un
   inventaire d'outils. C'est la cible PRINCIPALE : pas une intrusion, une
   mauvaise posture. MCP-RachiDAR la révèle en passif (AUTH_ABSENTE,
   INVENTAIRE_OUTILS_EXPOSE, VERSION_PROTOCOLE_OBSOLETE, SERVEUR_NON_DECLARE).
2. **Attaquant sur le réseau interne, sans contrôle de la sonde.** Tente un
   rebinding DNS (Host usurpé), une désynchronisation en-tête/corps, l'appel
   d'un outil non autorisé. Il peut DÉFORMER ses requêtes pour évader la
   détection (voir `docs/BANC_EVASION.md`). Il ne contrôle NI le point de
   capture NI les serveurs.
3. **Attaquant qui contrôle un serveur MCP (ou l'hôte).** Hors de portée d'une
   sonde réseau pour ce qui se passe DANS le serveur : voir hors-périmètre.

## Hypothèses de confiance

- La sonde et son point de capture sont dignes de confiance (ni compromis, ni
  contrôlés par l'attaquant).
- La politique déclarative (`policy/mcp_autorises.yml`) reflète l'intention
  légitime de l'organisation (serveurs, hôtes, outils, sorties autorisés).
- Le trafic d'intérêt est OBSERVABLE au point de capture (hypothèse centrale,
  détaillée plus bas) et, pour le contenu applicatif, N'EST PAS chiffré de bout
  en bout sans point de déchiffrement.

## Hors-périmètre (assumé, pas caché)

- **Contenu chiffré sans déchiffrement.** En TLS de bout en bout sans point de
  terminaison ni déchiffrement, ni en-têtes ni corps ne sont visibles : la sonde
  ne juge rien du contenu applicatif (limite déjà listée). Atténuation mesurée en
  M8.2 : derrière un proxy inverse qui termine le TLS, le journal du proxy
  restaure l'essentiel de la détection pour la révision 2026-07-28 (en-têtes
  `Mcp-*`), mais pas pour l'époque héritée ni contre la désynchronisation
  (docs/DEPLOIEMENT_PROXY.md).
- **Ce qui se passe DANS un serveur MCP.** Empoisonnement d'outil au niveau de
  la logique applicative, portes dérobées dans le code du serveur, abus par un
  client légitimement authentifié : ce sont des problèmes applicatifs, pas de
  métadonnée réseau.
- **Attribution derrière un NAT.** Une source réécrite par un NAT perd son
  identité d'origine pour la connectivité sortante (limite déjà listée).
- **Évasions de transport contre un serveur complice.** HTTP/2 en clair ou
  WebSocket négociés par un serveur qui les accepte sortent de l'analyseur
  HTTP/1.1 (voir `docs/BANC_EVASION.md`).
- **Déni de service, épuisement de ressources** : non traités ici.

## Hypothèse CENTRALE : le placement de la sonde

Une sonde passive ne voit que le trafic qui PASSE devant elle. C'est la première
question d'un déployeur. On énumère les placements typiques et ce que la sonde y
voit (vu / partiel / invisible), honnêtement.

| Placement | Ce qui passe devant la sonde | Visibilité MCP |
|-----------|------------------------------|----------------|
| Port miroir / TAP sur un lien ou un commutateur dorsal | tout le trafic du segment copié | **vu** (c'est le déploiement cible : Zeek sur le TAP) |
| Réseau commuté, sonde sur un seul port d'accès | seulement le trafic de/vers cet hôte | **partiel** : on ne voit que les flux touchant le port surveillé ; un serveur MCP sur un autre port du commutateur est invisible sans miroir |
| Trafic est-ouest entre serveurs (même segment) | visible SI le segment est mis en miroir ou traverse un équipement surveillé | **partiel à vu** selon la topologie ; l'est-ouest non miroité est un angle mort classique |
| Pods Kubernetes, trafic inter-pods via le CNI | dépend du CNI et de l'endroit de capture (nœud, sidecar, eBPF) | **partiel** : une capture au niveau du nœud voit le trafic du nœud ; le trafic intra-nœud ou chiffré par le maillage (mTLS) peut échapper |
| Conteneurs sur le MÊME hôte (pont Docker) | visible en capturant sur l'interface du pont | **vu** (c'est ce que fait la démo en direct : Zeek sur le pont `mcp-sentinel-net`) |
| Serveur MCP en HTTPS, sonde réseau devant le point de terminaison TLS | du trafic chiffré | **invisible** pour le contenu (mesuré en M8.2 : Zeek ne produit qu'un `ssl.log`) |
| Serveur MCP en HTTPS, journal du proxy inverse qui termine le TLS (M8.2) | les en-têtes de chaque requête, pas le corps | **partiel** : révision 2026-07-28 vue (méthode, outil, version, authentification, Host) ; époque héritée et désynchronisation non vues |
| Trafic purement local (loopback, socket Unix, stdio) | ne traverse aucun lien réseau | **invisible** : un serveur MCP en transport stdio ou sur 127.0.0.1 local n'émet rien sur le réseau |

Conséquences honnêtes :

- Le dispositif vise un déploiement où le segment pertinent est MIROITÉ (TAP ou
  SPAN), ou une capture sur le pont des conteneurs. C'est réaliste pour un SOC,
  mais ce n'est PAS automatique : un serveur MCP sur un segment non observé, ou
  en transport local (stdio / loopback / socket Unix), échappe à TOUTE sonde
  réseau, la nôtre comme une autre.
- C'est aussi la raison pour laquelle le passif complète, sans remplacer, les
  approches qui interrogent l'hôte (un scanner actif, un agent sur la machine) :
  voir `docs/COMPARAISON.md`.

## Ce que l'attaquant NE peut pas faire dans ce modèle

- Il ne contrôle pas la sonde : il ne peut pas effacer les alertes déjà émises.
- Il ne peut pas rendre un flux invisible s'il DOIT passer par le segment
  surveillé en clair ; il peut seulement déformer la requête (évasions, M7.4) ou
  chiffrer/changer de transport (hors-périmètre ci-dessus).

## Attaques contre MCP-RachiDAR lui-même (mission 9)

| Attaque | Effet sans parade | Parade en place | Reste |
|---|---|---|---|
| **Empoisonnement du registre MCP** : publier dans le registre (ouvert) un serveur dont l'URL est celle d'un domaine très fréquenté | une alerte à chaque visite de ce domaine : SOC noyé (constaté : `huggingface.co` y figure ; faux positif `gtmetrix.com` sur CTU) | registre traité comme donnée NON FIABLE ; domaine mixte (nom générique) : le nom seul ne donne qu'un inventaire INFO, l'alerte exige une preuve de chemin (docs/REGISTRE_MCP.md) | un nom ÉVOCATEUR empoisonné (« mcp » dans le nom) alerte encore ; perte de rappel sur les vrais services à nom générique |
| **Usurpation de l'adresse de la sonde active** (empoisonnement ARP sur le réseau local) pour que les sondes passives écartent le trafic de l'attaquant | trafic de l'attaquant invisible | un échange n'est écarté que s'il correspond à une ligne du journal de la sonde (adresse ET port source, cible, instant) ; sans journal, rien n'est écarté ; test d'usurpation | un attaquant qui reprend exactement le port source et l'instant d'une requête journalisée (fenêtre de 10 s) ; intégrité du journal (mission 10) |
| **Sonde active détournée** (politique modifiée pour élargir les plages) | scanner du réseau | désactivée par défaut, plages déclarées, journal de chaque requête | intégrité de la politique (mission 10) |
| **Fausse identité annoncée** (9B.1, 9B.5) : un serveur annonce le nom et la version d'un autre produit | (a) fausse alerte VERSION_VULNERABLE_CONNUE contre un serveur sain ; (b) vraie version vulnérable masquée en annonçant une version corrigée ou rien | identité traitée comme DÉCLARATIVE (spécification : « not verified by the protocol ») : constat qui demande de confirmer la version installée ; aucune décision de sécurité sur la seule identité ; produit ambigu = pas de CVE | (b) reste entier : un serveur qui ment sur sa version n'est pas vu par cette règle (les règles de comportement, accès sans jeton par exemple, restent indépendantes de l'identité) |
| **Changement d'identité à la même adresse** (9B.5) pour éclater ses constats ou se faire passer pour une mise à jour | constats répartis, inventaire SERVEUR_REMPLACE noyé | SERVEUR_REMPLACE visible dans l'inventaire et la fiche analyste ; le comportement reste regroupé par époque | un attaquant qui garde l'identité annoncée en changeant de logiciel n'est pas vu par 9B.5 |
| **Rafale étalée** (9B.2) : moins de 18 requêtes par fenêtre de 10 s | pas d'alerte de fréquence | seuil à calibrer sur le trafic de l'organisation | limite inhérente à un seuil |
| **Rebinding HTTPS sans nom TLS** (9B.6) : connexion par adresse IP, ou ClientHello chiffré (ECH) | tentative invisible | aucune | un navigateur victime de rebinding envoie un nom (celui de l'attaquant) : le cas sans nom concerne surtout un attaquant direct, pas la victime d'une page piégée |
| **Fichiers d'état altérés** (9B.2, 9B.3 : `etat_glissant.json`, `etat-constats.json`) | alertes supprimées ou constats clos à tort | écriture atomique | intégrité des fichiers de MCP-RachiDAR (mission 10) |

## Renvois

- Voies de déploiement et débit soutenable : `docs/ARCHITECTURE.md`,
  `docs/PERFORMANCES.md`.
- Évasions applicatives mesurées : `docs/BANC_EVASION.md`.
- Comparaison passif / actif : `docs/COMPARAISON.md`.
- Limites transverses (TLS, NAT, trafic de labo) : `docs/EVALUATION.md`.

## Limite : un en-tête d'authentification présent n'est pas un en-tête valide

Audit du 2026-12-10, constat 5. Une sonde passive voit QU'un en-tête `Authorization` est
présent, pas s'il est valable. Deux conséquences, sans correction possible en passif :

- un client qui envoie `Authorization: n'importe quoi` ne lève pas AUTH_ABSENTE, même si le
  serveur ne vérifie rien et répond ;
- à l'inverse, un serveur qui accepte un jeton faux ressemble à un serveur protégé.

Ce que l'outil sait quand même dire : le serveur fantôme (SERVEUR_NON_DECLARE), le rebinding,
la désynchronisation et les outils interdits ne dépendent pas de cet en-tête. Pour trancher,
la sonde ACTIVE pose la question SANS jeton (docs/SONDE_ACTIVE.md) : une réponse positive
prouve que le serveur est ouvert, quoi que les clients envoient.
