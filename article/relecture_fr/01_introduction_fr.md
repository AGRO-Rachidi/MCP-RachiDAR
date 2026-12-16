# Introduction (version 4, 2026-12-15) : traduction française pour relecture

Traduction fidèle de article/sections/01_introduction.tex. Mêmes chiffres que la
version 3 ; ce qui change, c'est la manière de raconter (voir
mesures/m11/etude/SYNTHESE.md). L'ancienne version reste dans l'historique Git.

---

En 2025, une faille de MCP Inspector, l'outil officiel de débogage du Model Context
Protocol (MCP), a montré qu'il faut très peu pour exposer une machine. Son proxy local
n'authentifiait pas le client qui lui parlait : une requête non authentifiée pouvait lui
faire lancer des commandes et exécuter du code sur la machine du développeur
(CVE-2025-49596). La même année, on a découvert que les serveurs HTTP construits avec le
SDK TypeScript officiel avant la version 1.24.0 laissaient la protection contre le
rebinding DNS désactivée par défaut ; une page web ouverte dans le navigateur de la
victime pouvait alors joindre un serveur non authentifié tournant sur cette machine
(CVE-2025-66414).

MCP est le moyen par lequel les applications d'IA atteignent des outils et des données
externes. Un serveur expose des outils ; un agent d'IA les liste et les appelle par des
requêtes JSON-RPC, le plus souvent en HTTP. Démarrer un serveur prend une commande, et
rien dans le protocole n'oblige à le déclarer ou à le faire approuver. Sur l'Internet
public, cette liberté est souvent mal utilisée. Sur les 7 973 serveurs distants actifs
validés par Zhou et al., 40,55 % n'exigeaient aucune authentification, et Padilla a
constaté que 41,6 % des serveurs confirmés avaient disparu entre deux campagnes menées à
trois jours d'écart. Dans les entreprises, des développeurs et d'autres salariés
démarrent de tels serveurs sans prévenir l'équipe de sécurité. L'OWASP MCP Top 10 range
ces *serveurs MCP fantômes* parmi les risques à part entière, et la taxonomie MCP-38
compte les serveurs non autorisés parmi ses 38 menaces.

Un centre opérationnel de sécurité (SOC) veut donc des réponses à trois questions
simples : quels serveurs MCP tournent sur notre réseau, qui leur parle, et à quel point
sont-ils exposés ? Plusieurs familles d'outils répondent en partie. Les détecteurs sur
poste lisent les processus et les fichiers de configuration des machines où ils sont
installés ; un serveur dans un conteneur, une machine virtuelle ou un portable non géré
leur échappe. Les passerelles commerciales reconnaissent MCP dans le trafic qu'elles
relaient, après l'avoir déchiffré. Les études de mesure sondent les serveurs publics
depuis Internet. Le travail le plus proche est un ensemble de signatures libres pour Zeek
et Suricata qui reconnaissent les requêtes MCP en HTTP clair, ainsi que MCPHawk, qui
écoute les messages MCP sur une interface locale pour aider les développeurs à déboguer.
Ces signatures ont été écrites pour l'ancienne version du protocole, à sessions, et pour
des outils d'attaque précis ; d'après nos recherches, aucune ne reconnaît la révision
sans état 2026-07-28, ne compare le trafic à ce que l'organisation a autorisé, ni ne
publie de résultats sur un trafic que ses auteurs n'ont pas produit eux-mêmes.

Notre point de départ a été une observation simple. Partout où HTTP circule en clair, ou
est déchiffré à un endroit que le SOC surveille déjà (un proxy inverse, par exemple), MCP
se lit sur le fil. Chaque requête nomme sa méthode JSON-RPC dans le corps, et la révision
2026-07-28 répète même la méthode et sa cible dans les en-têtes HTTP. Un capteur placé
sur un point de surveillance existant peut donc voir quels clients utilisent quels
serveurs MCP, y compris des serveurs qu'aucun agent sur poste ne connaît, sans rien
installer d'un côté ni de l'autre. Le nom de notre outil vient de cette idée : par
défaut, MCP-RachiDAR se comporte comme un radar passif, il ne fait qu'écouter.

Transformer cette observation en un capteur auquel un analyste peut se fier a demandé
plus de travail que prévu. Deux versions du protocole coexistent, l'une qui ouvre une
session par une poignée de main `initialize`, l'autre qui ne garde aucun état, et
d'autres logiciels, comme les serveurs de langage et les protocoles entre agents, parlent
aussi JSON-RPC. Les en-têtes et le corps peuvent se contredire ; dans ce cas, un
intermédiaire qui croit les en-têtes et un serveur qui exécute le corps agissent sur deux
requêtes différentes. Le comportement normal ressemble aussi à une attaque. La réponse
`401` qui ouvre chaque échange OAuth ressemble à une intrusion ratée. La répétition
aggrave les choses : pendant une démonstration en direct de 30 minutes, sur un trafic que
nous avions produit, nos capteurs ont enregistré 179 détections brutes, bien plus qu'un
analyste ne peut en lire, et la plupart répétaient un problème déjà vu sur le même
serveur. Enfin, un capteur passif ne peut pas voir un serveur que personne n'utilise.

MCP-RachiDAR est notre réponse à ces quatre problèmes. Deux capteurs passifs, l'un qui
lit des captures de paquets et l'autre sous forme de paquet Zeek, appliquent les mêmes
règles aux deux versions du protocole. Ils comparent la méthode et la cible annoncées
dans les en-têtes à celles du corps, et signalent à la fois la tentative et le fait que
le serveur l'ait acceptée ou non. Un modèle de constats transforme ensuite les détections
brutes en constats de trois sortes (une faiblesse d'un serveur, une tentative d'un
client, ou un comportement normal qui met seulement à jour l'inventaire) ; les 179
détections de la démonstration sont devenues six constats. Un court fichier de politique
dit quels serveurs, outils et versions du protocole l'organisation autorise. Pour ce que
l'écoute ne peut pas révéler, une sonde active facultative en lecture seule et un
inventaire des postes par osquery comblent une partie du manque, et nous mesurons ce que
chacune de ces sources rate.

Nous avons évalué l'outil sur trois sortes de données, en gardant notre propre trafic à
part de celui des autres. La première est un corpus étiqueté de 48 flux que nous avons
produits dans notre laboratoire, y compris du trafic des clients officiels des SDK ; les
deux capteurs donnent les détections attendues sur les 48, avec et sans politique. La
deuxième se compose de deux captures enregistrées par un tiers avant l'existence de MCP.
La première a révélé des défauts dans notre code, que nous avons corrigés. Nous avions
mis la seconde de côté, et sur elle les capteurs corrigés n'ont levé aucun faux positif,
sans aucune autre modification. La troisième est un ensemble de dix serveurs pris dans le
registre officiel de MCP : les deux capteurs ont reconnu les dix, et trois d'entre eux,
qui écoutaient sur toutes les interfaces réseau, répondaient à n'importe quelle machine
sans authentification.

Certains résultats nous ont surpris. Les SDK officiels Python et TypeScript rejettent une
requête dont les en-têtes et le corps se contredisent, comme l'exige la spécification,
alors qu'un serveur non conforme que nous avons écrit pour l'expérience l'exécute ; les
deux capteurs signalent la tentative et son acceptation. Le modèle de constats cache
moins que nous ne le craignions : il signale encore 33 des 36 vrais problèmes que les
détections brutes repèrent dans nos données, et les trois qu'il perd viennent tous d'un
seul produit. Zeek avec notre paquet a traité une capture rejouée à environ 175 Mb/s sur
un vieil ordinateur portable, et nous n'avons pas pu distinguer le surcoût du paquet du
bruit de mesure. La surveillance passive perd dans une situation. Dans nos simulations,
elle ne trouve jamais un serveur qui ne reçoit aucune requête, alors qu'un balayage
périodique en trouve un dans 61,3 % des essais ; nous recommandons donc de combiner les
deux.

Nos contributions sont les suivantes.

- À notre connaissance, MCP-RachiDAR est le premier capteur passif libre qui reconnaît
  les deux époques du protocole MCP, y compris la révision sans état 2026-07-28, et qui
  vérifie le trafic observé par rapport à une politique déclarative. Son paquet Zeek
  n'ajoute aucun surcoût mesurable (sections 5 et 7).
- Nous montrons comment détecter la désynchronisation entre en-têtes et corps dans MCP
  et mesurons comment les implémentations réelles la traitent (sections 5.3 et 7).
- Nous proposons un modèle de constats qui sépare les faiblesses des serveurs, les
  tentatives des clients et le comportement normal du protocole, et nous mesurons ce
  qu'il cache : 3 des 36 vrais problèmes de nos données, tous dans un seul produit
  (sections 5.4 et 7).
- Nous mesurons la couverture de la découverte passive, active et sur poste, et
  quantifions, par une analyse de sensibilité, quand la surveillance passive perd
  (sections 5.5 et 7).

Nous rapportons aussi des constats annexes sur l'écosystème MCP (section 8) et la façon
dont nous avons attaqué puis durci l'outil lui-même (section 9).

**Disponibilité.** Le code, le corpus étiqueté et les scripts d'évaluation sont
publics.
