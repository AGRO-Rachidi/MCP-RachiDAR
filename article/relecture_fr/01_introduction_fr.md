# Section 1 : Introduction (version 2, française, pour relecture)

Traduction fidèle de article/sections/01_introduction.tex (version 2, réécrite dans la
forme des introductions de USENIX Security, IEEE S&P, CCS et NDSS).

---

Les agents IA atteignent de plus en plus les outils et les données par le Model Context
Protocol (MCP). Chaque serveur MCP auquel ils se connectent est une nouvelle porte
d'entrée dans le réseau. Dans MCP Inspector, l'outil officiel de débogage, l'absence
d'un contrôle d'authentification permettait à des requêtes non authentifiées de lancer
des commandes sur la machine (CVE-2025-49596) ; dans le SDK officiel TypeScript, les
serveurs n'activaient pas par défaut la protection contre le rebinding DNS, si bien
qu'une page web malveillante pouvait atteindre un serveur local par le navigateur de la
victime (CVE-2025-66414). Ces serveurs se déploient en quelques minutes, ne demandent
aucun enregistrement et tournent souvent sans authentification : parmi 7 973 serveurs MCP
distants actifs sur Internet, 40,55 % ne demandaient aucune authentification [Zhou], et
41,6 % des serveurs confirmés avaient disparu entre deux campagnes de mesure espacées de
trois jours [Padilla]. Dans les organisations, la même facilité de déploiement produit
des serveurs MCP *fantômes* : des serveurs que les équipes de sécurité ne connaissent
pas, désormais rangés parmi les risques à part entière par l'OWASP et par la taxonomie
de menaces MCP-38.

Un centre opérationnel de sécurité (SOC) doit donc répondre à trois questions : quels
serveurs MCP tournent sur son réseau, qui les utilise, et comment ils sont exposés. Les
approches actuelles n'y répondent qu'en partie. Les détecteurs sur poste inspectent les
processus et les fichiers de configuration des machines gérées ; par construction, ils
ne voient pas les serveurs sur les machines qu'ils n'équipent pas, comme les conteneurs,
les machines virtuelles ou les machines non gérées. Les passerelles commerciales classent
le trafic MCP qui passe par elles. Les études de mesure d'Internet sondent des serveurs
publics une seule fois. Aucune ne surveille un réseau interne en continu, et aucune n'est
à la portée d'un petit SOC sans déployer d'agents ni dérouter le trafic.

Notre observation clé est que MCP est visible sur le fil, partout où HTTP circule en
clair ou est déchiffré en un point que le SOC observe. Chaque requête porte une méthode
JSON-RPC dans son corps, et la révision 2026-07-28 du protocole recopie aussi la méthode
et sa cible dans des en-têtes HTTP. Un capteur passif placé là où un SOC collecte déjà le
trafic peut donc observer les échanges entre clients et serveurs, y compris ceux de
serveurs qu'aucun agent de poste ne connaît, sans rien installer ni sur les clients ni
sur les serveurs.

Transformer cette observation en détecteur utilisable pose quatre défis.
*(D1) Deux époques du protocole.* Les révisions jusqu'à 2025-11-25 reposent sur des
sessions et une poignée de main `initialize` ; la révision 2026-07-28 est sans état. Un
capteur doit reconnaître les deux, sans prendre pour du MCP d'autres protocoles qui
utilisent aussi JSON-RPC.
*(D2) La désynchronisation en-tête et corps.* Quand les en-têtes et le corps ne
concordent pas, un intermédiaire qui se fie aux en-têtes et un serveur qui exécute le
corps voient deux requêtes différentes.
*(D3) Le volume d'alertes.* Un comportement normal du protocole, comme le `401` qui
ouvre tout parcours OAuth, ressemble à une attaque échouée ; un détecteur naïf en noie
les analystes.
*(D4) La couverture.* Un capteur passif ne peut pas voir un serveur qui ne reçoit aucun
trafic.

Nous présentons MCP-SENTINEL, un capteur et une couche de gouvernance open source qui
répondent à ces défis. Deux capteurs passifs, un analyseur de captures de paquets et un
paquet Zeek, partagent un même jeu de règles qui couvre les deux époques (D1). Ils
comparent la méthode et la cible portées par les en-têtes avec celles portées par le
corps, et signalent à la fois la tentative et son acceptation (D2). Les détections
brutes sont regroupées en *constats* selon un principe en trois cas : une faiblesse du
serveur, une tentative malveillante d'un client, ou un comportement normal du protocole,
seulement noté à l'inventaire (D3). Une politique déclarative permet au SOC d'indiquer
quels serveurs, outils et versions il autorise. Enfin, une sonde active en lecture seule
et un inventaire de poste complètent la vue passive, et nous mesurons les angles morts
de chaque source (D4).

Nous évaluons MCP-SENTINEL sur un corpus étiqueté qui comprend du trafic de clients SDK
officiels, sur deux vraies captures tierces enregistrées avant l'existence de MCP, et
sur dix serveurs tiers du registre officiel de MCP. Les deux capteurs donnent les
détections attendues sur les 48 flux du corpus, avec et sans politique. Sur les captures
tierces, ils ne lèvent aucun faux positif : les défauts révélés par la première capture
ont été corrigés, et la seconde, tenue à l'écart, a confirmé les corrections sans
changement. Avec notre paquet, Zeek a traité une capture rejouée à environ 210 à
220 Mb/s sur une seule machine ordinaire, sans surcoût mesurable dû au paquet. Le modèle
par constats réduit le volume présenté aux analystes sans perdre aucun des 33 problèmes
signalés par les détections brutes sur nos jeux de données ; le parcours OAuth officiel
ne produit aucun constat d'authentification, et aucun constat du tout une fois le
serveur déclaré dans la politique. La désynchronisation en-tête et corps est rejetée par
le SDK officiel Python, comme l'exige la spécification, et acceptée par un serveur
volontairement non conforme que nous avons écrit ; les deux capteurs signalent la
tentative et son acceptation. La surveillance passive perd cependant face aux serveurs
inactifs : elle ne trouve jamais un serveur qui ne reçoit aucune requête, alors qu'un
balayage périodique le trouve dans 61,3 % des cas dans notre simulation. Nos résultats
plaident donc pour une découverte hybride plutôt que pour la seule surveillance passive.

En résumé, nos contributions sont les suivantes :
- À notre connaissance, le premier capteur passif open source qui reconnaît MCP sur le
  fil, pour les deux époques du protocole, avec un paquet Zeek qui n'ajoute aucun
  surcoût mesurable (section 5).
- La détection de la désynchronisation en-tête et corps dans MCP, et une mesure de la
  façon dont les implémentations la traitent (sections 5 et 7).
- Un modèle par constats, fondé sur un principe en trois cas qui sépare les faiblesses
  du serveur, les tentatives des clients et le comportement normal du protocole
  (section 5).
- Une mesure de la couverture des découvertes passive, active et sur poste, avec une
  analyse de sensibilité qui montre quand la surveillance passive perd (section 7).

Nous rapportons aussi des constats annexes sur l'écosystème MCP (section 8) et le
durcissement de l'outil lui-même (section 9). Le code, le corpus et les scripts
d'évaluation sont publics.

---

## Décisions prises (2026-12-10)

- Titre : « MCP-SENTINEL: Passive Network Discovery and Governance of Shadow and
  Vulnerable MCP Servers ». Forme « Système : ce qu'il fait », la plus courante dans les
  grandes conférences de sécurité ; le nom de l'outil devient la référence citée.
- Affiliation : « Independent Researcher, Benin » (déjà le libellé du projet).
