# Section 1 : Introduction (version 3, française, pour relecture)

Traduction fidèle de article/sections/01_introduction.tex, version 3, réécrite selon
docs/GUIDE_STYLE_ARTICLE.md (11 introductions de USENIX Security, CCS, NDSS et S&P).

---

Les applications d'IA se connectent à des outils et à des données externes par le Model
Context Protocol (MCP). Un serveur MCP expose un ensemble d'outils qu'un agent IA peut
lister et appeler par des requêtes JSON-RPC, en général sur HTTP. Rien dans le protocole
n'oblige un serveur à être enregistré ou approuvé avant que des clients ne l'utilisent.
Des failles dans des logiciels MCP très utilisés montrent ce que peut coûter un serveur
exposé. Par exemple, le proxy de MCP Inspector, l'outil officiel de débogage,
n'authentifiait pas les requêtes de son client, si bien qu'une requête non authentifiée
pouvait lancer des commandes MCP et exécuter du code sur la machine (CVE-2025-49596). De
même, les serveurs HTTP construits avec le SDK officiel TypeScript avant la version
1.24.0 n'activaient pas par défaut la protection contre le rebinding DNS, ce qui
permettait à une page web malveillante d'atteindre un serveur local non authentifié par
le navigateur de la victime (CVE-2025-66414).

Ce genre d'exposition est courant sur Internet. Zhou et al. ont validé 7 973 serveurs
MCP distants actifs et ont trouvé que 40,55 % d'entre eux ne demandaient aucune
authentification. Padilla rapporte que 41,6 % des serveurs confirmés avaient disparu
entre deux campagnes de mesure espacées de trois jours, ce qui fait du balayage
périodique un mauvais moyen de les suivre. Dans les organisations, les mêmes serveurs
apparaissent à l'insu de l'équipe de sécurité. L'OWASP MCP Top 10 range ces *serveurs
MCP fantômes* parmi les risques à part entière, et la taxonomie MCP-38 compte les
serveurs non autorisés parmi ses 38 menaces.

Un centre opérationnel de sécurité (SOC) doit donc savoir quels serveurs MCP tournent
sur son réseau, qui les utilise et comment ils sont exposés. Les travaux existants ne
répondent qu'en partie à ces questions. Les détecteurs sur poste inspectent les
processus et les fichiers de configuration des machines qu'ils équipent ; un serveur qui
tourne dans un conteneur, une machine virtuelle ou une machine non gérée leur échappe
donc. Les passerelles commerciales identifient MCP dans le trafic qu'elles relaient, mais
seulement après inspection TLS, et les études de mesure sondent des serveurs publics
depuis Internet. Des signatures open source pour Zeek et Suricata reconnaissent
désormais les requêtes MCP en HTTP clair, et un outil de développeur intercepte les
messages MCP sur une interface locale pour le débogage. Ces signatures visent l'époque à
session et des outils d'attaque précis. Aucun de ces outils ne reconnaît la révision
sans état 2026-07-28, ne confronte le trafic à la politique propre de l'organisation, ni
ne publie d'évaluation sur du trafic tiers.

Nous observons que MCP peut se lire directement dans le trafic réseau, partout où HTTP
circule en clair ou est déchiffré en un point que le SOC surveille déjà. Chaque requête
nomme sa méthode JSON-RPC dans le corps, et la révision 2026-07-28 du protocole répète la
méthode et sa cible dans des en-têtes HTTP. Un capteur passif placé à un point de
surveillance existant peut donc voir quels clients parlent à quels serveurs MCP, y
compris des serveurs qu'aucun agent de poste ne connaît, sans rien installer ni d'un
côté ni de l'autre.

Construire un tel capteur pose quatre défis. Premièrement, deux époques du protocole
coexistent. Les révisions jusqu'à 2025-11-25 ouvrent des sessions par une poignée de
main `initialize`, alors que la révision 2026-07-28 est sans état, et d'autres
protocoles utilisent aussi JSON-RPC. Deuxièmement, quand les en-têtes et le corps d'une
requête ne concordent pas, un intermédiaire qui se fie aux en-têtes et un serveur qui
exécute le corps agissent sur des requêtes différentes. Troisièmement, le comportement
normal du protocole ressemble à du trafic d'attaque. La réponse `401` qui ouvre tout
parcours OAuth, par exemple, ressemble à une intrusion échouée, et un détecteur naïf
noie les analystes sous ce genre d'alertes. Quatrièmement, un capteur passif ne peut pas
voir un serveur qui ne reçoit aucun trafic.

Nous présentons MCP-RachiDAR, un capteur et une couche de gouvernance open source pour
MCP. Par défaut, comme un radar passif, il repère ses cibles sans émettre le moindre signal. Deux capteurs passifs, un analyseur de captures de paquets et un paquet Zeek,
appliquent un même jeu de règles aux deux époques du protocole. Ils comparent la méthode
et la cible des en-têtes avec celles du corps, et signalent à la fois la tentative et
son acceptation. Un modèle par constats range ensuite chaque détection brute dans l'un
de trois cas : une faiblesse du serveur, une tentative d'un client, ou un comportement
normal qui met seulement l'inventaire à jour. Une politique déclarative permet au SOC
d'indiquer quels serveurs, outils et versions du protocole il autorise. Enfin, une
sonde active en lecture seule et un inventaire de poste fondé sur osquery couvrent ce
que l'observation passive manque, et nous mesurons les angles morts de chaque source.

Nous évaluons MCP-RachiDAR sur un corpus étiqueté qui comprend du trafic de clients SDK
officiels, sur deux captures de trafic tierces enregistrées avant l'existence de MCP, et
sur dix serveurs tiers du registre officiel de MCP. Les deux capteurs produisent les
détections attendues sur les 48 flux du corpus, avec et sans politique. Sur les captures
tierces, ils ne lèvent aucun faux positif. La première capture a révélé des défauts que
nous avons corrigés, et la seconde, tenue à l'écart jusque-là, n'a demandé aucune autre
modification. Avec notre paquet, Zeek a traité une capture rejouée à environ
175 Mb/s sur une seule machine ordinaire, et le paquet n'a ajouté aucun surcoût
mesurable. Le modèle par constats signale encore 33 des 36 vrais problèmes relevés par les
détections brutes sur nos jeux de données. Le parcours OAuth officiel ne produit aucun
constat d'authentification, et aucun constat du tout une fois le serveur déclaré dans
la politique. Les SDK officiels Python et TypeScript rejettent les requêtes dont les en-têtes et le corps
ne concordent pas, comme l'exige la spécification, alors qu'un serveur non conforme que
nous avons écrit pour l'expérience les exécute. Les deux capteurs signalent la tentative
et son acceptation. La surveillance passive perd bel et bien face aux serveurs inactifs.
Elle ne trouve jamais un serveur qui ne reçoit aucune requête, alors qu'un balayage
périodique trouve un tel serveur dans 61,3 % de nos simulations ; nous recommandons donc
une découverte hybride.

En résumé, nos contributions sont les suivantes :
- Nous construisons, à notre connaissance, le premier capteur passif open source qui
  reconnaît les deux époques de MCP, y compris la révision sans état 2026-07-28, et
  confronte le trafic observé à une politique déclarative. Son paquet Zeek n'ajoute aucun
  surcoût mesurable (section 7).
- Nous détectons la désynchronisation en-tête et corps dans MCP et mesurons comment les
  implémentations la traitent (sections 5 et 7).
- Nous concevons un modèle par constats qui sépare les faiblesses du serveur, les
  tentatives des clients et le comportement normal du protocole, et nous montrons qu'il
  cache 3 vrais problèmes sur 36 dans nos jeux de données, tous dans un même produit (sections 5 et 7).
- Nous mesurons la couverture des découvertes passive, active et sur poste, et
  quantifions par une analyse de sensibilité quand la surveillance passive perd
  (section 7).

Nous rapportons aussi des constats annexes sur l'écosystème MCP (section 8) et le
durcissement de l'outil lui-même (section 9).

**Disponibilité.** Le code, le corpus étiqueté et les scripts d'évaluation sont publics.

---

## Ce qui a changé par rapport à la version 2, et pourquoi

- Ouverture : un fait simple et vérifiable, puis les CVE introduites par « Par exemple »,
  avec leur mécanisme (aucune des 11 introductions étudiées n'ouvre sur une CVE).
- Formule choc supprimée (« chaque serveur est une nouvelle porte d'entrée »).
- Chaque chiffre est attribué dans sa phrase (« Zhou et al. ont validé… »).
- « Nous » seulement à partir du quatrième paragraphe ; défis comptés « Premièrement…
  Quatrièmement » ; contributions qui commencent par un verbe.
- Au plus un deux-points ou point-virgule par phrase ; 22 mots par phrase en moyenne,
  aucune au-delà de 40 ; aucun mot marqueur de prose d'IA (vérifié par un script).
- Orthographe américaine dans tout l'article.
