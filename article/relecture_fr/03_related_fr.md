# Section 3 : Travaux connexes (version française, pour relecture)

Traduction fidèle de article/sections/03_related.tex (version 2, 2026-12-16).

---

**Reconnaître MCP sur le fil.** Le travail le plus proche du nôtre vient de praticiens. ThreatDefence
publie un script Zeek qui reconnaît les messages à session `initialize`, `tools/list` et `tools/call`
en HTTP clair et signale les accès sans authentification ; Theori publie des règles Suricata qui
reconnaissent les noms de méthodes et d'en-têtes de MCP. Les deux ont été écrits en pensant aux
outils d'attaque et à l'époque à session. MCPHawk captait les messages MCP sur la machine d'un
développeur pour l'aider à déboguer. Sohail avait montré pourquoi il faut des règles dédiées : le
trafic MCP ne levait presque aucune alerte dans Suricata avec les règles ET Open, et aucun signal de
balise dans RITA. Nous avons refait la partie Suricata sur nos propres captures, avec le même
résultat (section 7.9). Le tableau 2 place ces projets à côté du nôtre. Quand TLS cache le contenu,
une autre ligne de recherche devine quel modèle ou quelle tâche traite un service de LLM en ligne,
d'après la taille des paquets et leur rythme. Nous ne l'avons pas essayé sur MCP.

**Postes et passerelles.** Canale et Soulis cherchent les agents d'IA non autorisés depuis
l'intérieur des machines Windows, par les processus, la table TCP, le cache DNS et les fichiers de
configuration. Ils ont évalué l'approche sur une machine et rapportent que les machines virtuelles,
les conteneurs et WSL 2 lui échappent. Une sonde réseau n'a pas ce trou précis, à condition que le
trafic passe devant elle. ADR collecte toutes les heures les journaux locaux des outils de
programmation par IA et y cherche des attaques portées par le contenu. Shaw prend une seule politique
de gouvernance et compare quatre endroits où l'appliquer, dont une passerelle MCP et un proxy de
sortie. Cloudflare Gateway reconnaît MCP à ses en-têtes dans le trafic dont il inspecte le TLS, et
peut bloquer les requêtes qui contournent un portail approuvé, ce qu'une sonde passive ne peut pas
faire. En échange, chacune de ces solutions exige un agent sur la machine ou un point de contrôle sur
le chemin du trafic.

**Mesures de serveurs publics.** Plusieurs études ont regardé MCP depuis Internet. Padilla a réuni
des serveurs à partir de onze sources publiques et les a audités par des tests actifs. Zhou et al. ont
intercepté les échanges OAuth de leur propre client, envoyé des demandes d'autorisation modifiées à
des serveurs publics, et trouvé des défauts dans les 119 serveurs qu'ils ont pu tester. Wang et al. ont
sondé deux fois, à un mois d'écart, 1 000 entrées du registre officiel ; parmi les points d'accès dont
l'époque était observable, la plupart ne servaient encore que l'époque à session : une sonde qui
abandonnerait aujourd'hui l'ancienne époque manquerait la plupart d'entre eux. Le résultat qui touche le
plus directement notre évaluation est celui de Chen et al., pour qui les scanners de sécurité jugent
risqués la plupart des serveurs MCP, alors que moins de la moitié des alertes échantillonnées étaient
justes. Nous vérifions donc nos alertes contre une référence enregistrée hors de nos sondes, partout où
nous en avons une : étiquettes écrites à l'envoi de chaque requête, captures antérieures à MCP, ou
liste d'outils obtenue du serveur par un client officiel.

**Juger ce que font les serveurs et les outils.** Les scanners actifs, comme MCP Scanner de Cisco et
Ramparts, se connectent à un serveur et examinent ses outils, prompts et ressources avec des règles
YARA ou un modèle de langage. Mattsson et al. classent les descriptions d'outils malveillantes par
apprentissage automatique. Yuan et al. reconnaissent les outils piégés à l'activité réseau qu'ils
provoquent, derrière un proxy qui déchiffre TLS, et Sun et al. cherchent dans les SDK officiels les
écarts avec la spécification. Un SOC pourrait très bien les utiliser après notre sonde, qui dit qu'un
serveur existe et qui l'utilise, mais n'a pas d'avis sur le contenu de ses outils.

**Guides et taxonomies.** MCP-38 tire 38 menaces de la structure du protocole et les relie à STRIDE et
aux listes Top 10 de l'OWASP pour les LLM et les agents. L'OWASP MCP Top 10 recommande des sondes
passives qui reconnaissent le trafic MCP, à côté de balayages actifs, pour trouver les serveurs
fantômes. Le guide de la NSA demande des journaux d'audit qui contiennent les en-têtes HTTP et renvoie
à des scanners actifs pour les réseaux locaux. Nous nous sommes servis des deux premières listes pour
vérifier ce que couvrent nos détections (section 4).

**Deux lectures d'une même requête.** Le désaccord entre en-têtes et corps que nous détectons est
parent de la contrebande de requêtes HTTP (*request smuggling*), où deux composants lisent
différemment les mêmes octets. T-Reqs a trouvé de tels écarts par fuzzing différentiel et HDHunter par
des tests en boîte grise, tous deux en fouillant les implémentations avant qu'un attaquant ne le
fasse. Une sonde arrive plus tard, quand le trafic est réel, et peut encore dire que quelqu'un essaie
et si le serveur a suivi.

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
