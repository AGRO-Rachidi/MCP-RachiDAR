# Complémentarité : poste, réseau, passerelle

Demande du superviseur (2026-12-03, point 6) : tableau QUALITATIF ; aucune comparaison
chiffrée, les plateformes et les jeux d'évaluation étant différents. Ne rien en tirer
du type « meilleur que ».

Sources primaires :
- arXiv:2611.12377 (Canale et Soulis, 9 nov. 2026), lu sur arXiv le 2026-12-01
  (corps en partie par résumé, voir docs/VEILLE_2026-12.md) ;
- arXiv:2605.17380, ADR (Li et al., Uber, MIT, Oxford, MLSys 2026), lu sur arXiv le
  2026-12-01 (en partie par résumé) ;
- Cloudflare : changelog « MCP detection and dashboard » du 2026-08-12 et tutoriel
  « Detect MCP traffic in Gateway logs » (modifié le 2026-11-30), développeurs
  Cloudflare, lus le 2026-12-03.

| | Poste : 2611.12377 (Agent Detector) | Poste : ADR | Passerelle : Cloudflare Gateway | Réseau : MCP-SENTINEL |
|---|---|---|---|---|
| Point d'observation | le poste Windows (processus, table TCP, cache DNS, registre, fichiers) | le poste (bases locales de Cursor, Cline, Claude Code), toutes les heures | la passerelle de Cloudflare qui relaie le trafic HTTP des utilisateurs | un point de capture du réseau (miroir, TAP) ou un journal de proxy |
| Ce qu'il faut installer | un détecteur sur chaque poste (Intune) | un capteur sur chaque poste | la passerelle (organisation Zero Trust, filtrage HTTP actif) et le déchiffrement TLS (blog du 2026-08-14) | une sonde (Zeek ou capture) ; rien sur les postes ni les serveurs |
| Ce qui est détecté | des AGENTS non autorisés ; un serveur MCP n'est qu'un indice rattaché à son processus | menaces agentiques dans le contenu (injection, empoisonnement d'outil, fuite de secrets) | trafic MCP (sélecteur « Is MCP », bêta ; noms d'hôte, chemins /mcp et /sse, méthodes JSON-RPC dans les 1 024 premiers octets des POST) ; blocage hors portail approuvé | serveurs MCP et leur usage ; absence d'authentification, rebinding DNS, désynchronisation, versions, connectivité sortante ; serveurs non déclarés selon une politique |
| Lit le protocole MCP sur le fil | non | non (lit les journaux des outils) | oui, sur le trafic qu'elle relaie | oui |
| Agit | non (notification à l'utilisateur) | prévention en ligne pour les fuites de secrets | oui (blocage) | non en mode passif ; sonde active en lecture seule, optionnelle |
| Ne voit pas (selon ses auteurs ou par construction) | machines virtuelles, conteneurs, WSL 2, agents hors du poste ; configurations MCP de projet | serveurs du réseau hors des postes équipés | trafic qui ne passe pas par la passerelle ; le reste n'est pas précisé dans les pages lues | contenu chiffré sans proxy ou journal ; trafic hors du point de capture ; serveurs stdio (aucun trafic réseau) |
| Ouvert | oui (dépôt public) | oui (dépôt public) | non (service commercial) | oui |

## Lecture

Les trois familles regardent des endroits différents et se complètent : le poste voit
ce qui est installé et lancé, y compris les serveurs stdio, mais pas les machines
qu'il n'équipe pas ; la passerelle voit et bloque ce qui la traverse ; le réseau voit,
sans rien installer, les serveurs et l'usage qui y circulent, y compris dans des
conteneurs ou des machines virtuelles que le poste ne voit pas. MCP-SENTINEL ajoute
déjà une vue de poste (inventaire osquery, fusion des vues, docs/FUSION.md), sans
prétendre remplacer un détecteur dédié.

Ce tableau ne compare AUCUN chiffre : 2611.12377 est évalué sur une machine Windows,
ADR sur des tâches agentiques, Cloudflare ne publie pas de mesure dans les pages lues,
et MCP-SENTINEL sur du trafic de laboratoire et des captures tierces.
