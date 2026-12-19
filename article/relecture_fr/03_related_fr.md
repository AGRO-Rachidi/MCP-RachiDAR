# Section 3 : Travaux connexes (version française, pour relecture)

Traduction fidèle de article/sections/03_related.tex (version 2, 2026-12-16, revue de style du
2026-12-19).

---

**Reconnaître MCP sur le fil.** Le travail le plus proche du nôtre vient de praticiens. ThreatDefence
publie un script Zeek qui reconnaît les messages à session `initialize`, `tools/list` et `tools/call`
en HTTP clair et signale les accès sans authentification, et Theori publie des règles Suricata qui
reconnaissent les noms de méthodes et d'en-têtes de MCP. Les deux ont été écrits en pensant aux
outils d'attaque et à l'époque à session. MCPHawk captait les messages MCP sur la machine d'un
développeur, comme aide au débogage. Le SMDGF d'Anuguthala est plus proche de notre cadre. Zeek au
périmètre du réseau, osquery sur les postes et les journaux d'identité alimentent un score de risque,
et les serveurs au-dessus d'un seuil entrent dans un registre qui applique des politiques d'accès. Sa
couche réseau repose sur les seules métadonnées (rythme des connexions, certificats TLS et requêtes
DNS) et n'analyse pas les messages MCP ; il a été évalué sur un banc de deux agents et huit serveurs,
et son code et ses données sont disponibles sur demande. Pourquoi il faut des règles dédiées, Sohail
l'avait déjà montré : le trafic MCP ne levait presque aucune alerte dans Suricata avec les règles
ET Open, et aucun signal de balise dans RITA. Nous avons refait la partie Suricata sur nos propres
captures et obtenu le même résultat (section 7.9). Le tableau 2 place ces projets à côté du nôtre.
Quand TLS cache le contenu, une autre ligne de recherche devine quel modèle ou quelle tâche traite
un service de LLM en ligne, d'après la taille des paquets et leur rythme ; nous ne l'avons pas
essayé sur MCP.

**Postes et passerelles.** Canale et Soulis cherchent les agents d'IA non autorisés depuis
l'intérieur des machines Windows, par les processus, la table TCP, le cache DNS et les fichiers de
configuration. Ils ont évalué l'approche sur une machine et disent clairement que les machines
virtuelles, les conteneurs et WSL 2 lui échappent. Ce trou précis ne touche pas une sonde réseau,
tant que le trafic passe devant elle. ADR collecte toutes les heures les journaux locaux des outils
de programmation par IA et y cherche des attaques portées par le contenu des agents. Shaw prend une
seule politique de gouvernance et compare quatre endroits où l'appliquer, dont une passerelle MCP et
un proxy de sortie. Cloudflare Gateway reconnaît MCP à ses en-têtes de protocole dans le trafic dont
il inspecte le TLS et, sur les chemins réseau qu'il gère, peut bloquer les requêtes MCP qui ne sont
pas passées par un portail approuvé, chose qu'une sonde passive ne peut pas faire. Cloudflare ajoute
qu'empêcher ce contournement exige aussi que le serveur lui-même rejette les requêtes directes. Toutes
ces approches ont le même prix : un agent sur la machine, ou un point de contrôle sur le chemin du
trafic.

**Mesures de serveurs publics.** Plusieurs études ont mesuré MCP depuis Internet. Padilla a réuni
des serveurs à partir de onze sources publiques et les a audités par des tests actifs. Zhou et al. ont
intercepté les échanges OAuth de leur propre client, envoyé des demandes d'autorisation modifiées à
des serveurs publics, et trouvé des défauts dans les 119 serveurs qu'ils ont pu tester. Wang et al. ont
sondé deux fois, à un mois d'écart, 1 000 entrées du registre officiel ; parmi les points d'accès dont
l'époque était observable, la plupart ne servaient encore que l'époque à session, si bien qu'une
sonde qui abandonnerait aujourd'hui l'ancienne époque manquerait la plupart d'entre eux. Pour notre
évaluation, le résultat qui a le plus compté est celui de Chen et al. : les scanners de sécurité
jugent risqués la plupart des serveurs MCP, alors que moins de la moitié des alertes échantillonnées
étaient de vrais positifs. C'est pourquoi nous vérifions nos alertes contre une référence enregistrée
hors des sondes partout où nous en avons une, qu'il s'agisse d'étiquettes écrites à l'envoi de chaque
requête, de captures antérieures à MCP ou de la liste d'outils obtenue du serveur par un client
officiel.

**Juger ce que font les serveurs et les outils.** Une autre famille d'outils juge le contenu. Les
scanners actifs, comme MCP Scanner de Cisco et Ramparts, se connectent à un serveur et examinent ses
outils, prompts et ressources avec des règles YARA ou un modèle de langage. Mattsson et al. classent
les descriptions d'outils malveillantes par apprentissage automatique. Yuan et al. reconnaissent les
outils piégés à l'activité réseau qu'ils provoquent, derrière un proxy de l'homme du milieu qui
déchiffre TLS, et Sun et al. cherchent dans les SDK officiels les écarts avec la spécification. Ces
outils s'enchaînent naturellement après le nôtre : notre sonde dit qu'un serveur existe et qui
l'utilise, et n'a pas d'avis sur ce que contiennent ses outils.

**Guides et taxonomies.** MCP-38 tire 38 menaces de la structure du protocole et les relie à STRIDE et
aux listes Top 10 de l'OWASP pour les LLM et les agents. L'OWASP MCP Top 10 recommande des sondes
passives qui reconnaissent le trafic MCP, à côté de balayages actifs, pour trouver les serveurs
fantômes. Le guide de la NSA demande des journaux d'audit qui contiennent les en-têtes HTTP et renvoie
à des scanners actifs pour les réseaux locaux. Nous nous sommes servis des deux premières listes pour
vérifier ce que couvrent nos détections (section 4).

**Deux lectures d'une même requête.** Le désaccord entre en-têtes et corps que nous détectons est
parent de la contrebande de requêtes HTTP (*request smuggling*), où deux composants lisent
différemment les mêmes octets. T-Reqs a trouvé de tels écarts par fuzzing différentiel, et HDHunter
par des tests en boîte grise ; tous deux fouillent les implémentations à la recherche du défaut
avant qu'un attaquant ne le fasse. Une sonde arrive plus tard, une fois le trafic réel, et ce qu'elle
peut encore vous dire, c'est que quelqu'un essaie, et si le serveur a suivi.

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
| SMDGF (Anuguthala) | métadonnées réseau, poste, identité | non | non précisé | oui | oui | sur demande |
| **MCP-RachiDAR** | réseau, plus sonde et poste | oui | oui | oui | oui | oui |
