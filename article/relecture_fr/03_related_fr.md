# Section 3 : Travaux connexes (version française, pour relecture)

Traduction fidèle de article/sections/03_related.tex. Toutes les références ont été
vérifiées à la source le 2026-12-10 (API d'arXiv, GitHub, PDF de T-Reqs et HDHunter).

---

**Taxonomies et guides.** MCP-38 dérive 38 menaces propres à MCP de la structure du
protocole et rattache chacune à STRIDE et aux listes Top 10 de l'OWASP pour les LLM et
les agents. L'OWASP MCP Top 10 range les serveurs MCP fantômes parmi les risques et
recommande des capteurs passifs qui reconnaissent le trafic MCP, en plus de balayages
actifs. Le guide de la NSA sur MCP demande des journaux d'audit qui incluent les
en-têtes HTTP, et renvoie à des scanners actifs pour les réseaux locaux. Ces documents
disent quoi chercher. Notre travail fournit un capteur qui le cherche, et nous
rattachons nos détections aux deux listes en section 4.

**Mesures d'Internet.** Padilla a découvert des serveurs MCP à partir de onze sources de
données publiques et les a audités par des tests actifs. Zhou et al. ont intercepté les
parcours OAuth de leur propre client et envoyé des requêtes d'autorisation modifiées à
des serveurs publics ; ils ont trouvé des failles dans les 119 serveurs qu'ils ont pu
tester. Wang et al. ont sondé deux fois, à un mois d'intervalle, 1 000 entrées du
registre officiel de MCP, et ont trouvé que la plupart des points d'accès dont l'époque
du protocole était observable ne servaient encore que l'époque à session. Chen et al.
ont montré que les scanners de sécurité jugent la plupart des serveurs MCP risqués,
alors que moins de la moitié des alertes échantillonnées étaient de vrais positifs. Ces
études mesurent des serveurs publics de l'extérieur, à un instant donné. Nous
surveillons en continu le réseau interne d'une organisation et validons chaque détection
contre une vérité terrain indépendante, ce qui répond à la question de fiabilité
soulevée par Chen et al.

**Analyse du contenu et des implémentations.** Des scanners actifs, comme MCP Scanner de
Cisco et Ramparts, se connectent à un serveur et analysent ses outils, ses prompts et
ses ressources, avec des règles YARA ou un modèle de langage. Mattsson et al. classent
les descriptions d'outils malveillantes par apprentissage automatique. Yuan et al.
détectent les outils MCP piégés d'après l'activité réseau qu'ils produisent, derrière un
proxy d'interception qui déchiffre le TLS. Sun et al. cherchent dans les SDK officiels
les écarts avec la spécification. Ces approches jugent ce que fait un serveur ou un
outil. MCP-RachiDAR juge comment les serveurs sont exposés et utilisés, sans avoir
besoin d'y accéder.

**Gouvernance sur poste et en ligne.** Canale et Soulis détectent des agents IA non
autorisés sur des postes Windows à partir des processus, de la table TCP, du cache DNS
et des fichiers de configuration. Leur évaluation porte sur une seule machine, et ils
indiquent que les machines virtuelles, les conteneurs et WSL 2 échappent à la détection.
ADR collecte toutes les heures les journaux locaux des outils de développement assistés
par IA pour détecter des attaques portées par le contenu des agents. Shaw compare une
même politique de gouvernance appliquée en quatre points d'interception, dont une
passerelle MCP et un proxy de sortie. Cloudflare Gateway identifie MCP dans le trafic
inspecté en TLS d'après ses en-têtes de protocole, et peut bloquer les requêtes qui
contournent un portail approuvé. Toutes ces approches exigent un agent sur chaque
machine ou un point de contrôle sur le chemin du trafic. Notre capteur réutilise les
points de surveillance dont un SOC dispose déjà.

**Détection de MCP sur le réseau.** Sohail a montré que le trafic MCP ne produit presque
aucune alerte dans Suricata avec les règles ET Open, et aucun signal de balise dans RITA,
et notre propre comparaison confirme que des règles génériques le manquent. Des jeux de
règles communautaires reconnaissent désormais les requêtes MCP en HTTP clair.
ThreatDefence publie un script Zeek qui reconnaît les messages `initialize`, `tools/list`
et `tools/call` de l'époque à session et signale l'accès sans authentification. Theori
publie des règles Suricata qui reconnaissent les méthodes et les noms d'en-têtes MCP.
Tous deux visent des outils d'attaque et l'époque à session. MCPHawk interceptait les
messages MCP sur la machine d'un développeur, pour le débogage. À notre connaissance,
aucun capteur open source ne gère l'époque sans état 2026-07-28, ne compare les en-têtes
aux corps, ni n'évalue ses détections sur du trafic tiers. Sous TLS, des travaux
d'analyse de trafic déduisent le modèle ou la tâche de services LLM dans le nuage à
partir de la taille et du rythme des paquets ; appliquer ces méthodes à MCP est un
travail futur.

**Désynchronisation HTTP.** La désynchronisation en-tête et corps dans MCP appartient à la
famille de la contrebande de requêtes HTTP, où deux composants interprètent différemment
la même requête. T-Reqs a trouvé de tels écarts par fuzzing différentiel, et HDHunter par
des tests en boîte grise. Ces outils cherchent des différences d'interprétation dans les
implémentations. Nous détectons, dans le trafic réel, les requêtes dont les en-têtes MCP
et le corps ne concordent pas, et si le serveur les a acceptées.

**Tableau 2 : comparaison qualitative avec les travaux les plus proches.** Aucun chiffre
n'est comparé, car les plateformes et les jeux de données diffèrent. « Lit MCP » veut dire
que l'approche analyse les messages MCP.

| Travail | Point d'observation | Lit MCP | Époque 2026-07-28 | Politique de l'organisation | Continu, interne | Open source |
|---|---|---|---|---|---|---|
| Canale et Soulis | poste (Windows) | non | sans objet | liste d'autorisation | périodique | oui |
| ADR | poste (journaux des outils) | depuis les journaux | non précisé | non précisé | toutes les heures | oui |
| Cloudflare Gateway | passerelle, inspection TLS | oui | oui | oui | chemins gérés | non |
| Zhou et al. | Internet, actif | oui | non | non | ponctuel | non |
| Padilla | Internet, actif | oui | non | non | campagnes | annoncé |
| Règles communautaires | réseau (Zeek, Suricata) | oui | non | non | oui | oui |
| MCPHawk | interface locale (débogage) | oui | non (renifleur de 2025) | non | local seulement | oui |
| **MCP-RachiDAR** | réseau, plus sonde et poste | oui | oui | oui | oui | oui |

---

## Points d'honnêteté (pour information)

- La section 4 annoncée pour la correspondance OWASP et MCP-38 suit le plan ; si le plan
  change, ce renvoi sera corrigé.
- « notre propre comparaison confirme » renvoie à la mission 7 (Suricata avec ET Open :
  0 alerte sur notre corpus) ; la section 7 rappellera que ce corpus est construit
  autour de nos classes d'alerte.
- Deux constats de l'audit attaquant touchent ce que nous affirmons ici (plantage par un
  paquet, arguments d'outils écrits en entier) : la section 9 ne pourra rien affirmer
  sur la robustesse ou la minimisation avant leur correction.
