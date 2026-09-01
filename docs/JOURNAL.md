# Journal de bord — MCP-SENTINEL

## Écarts assumés par rapport au mémoire officiel

| Date | Sujet | Mémoire officiel | Décision retenue | Justification |
|------|-------|-------------------|-------------------|----------------|
| 2026-09-01 | Planning | 36 semaines, soutenance oct. 2027, article IEEE | 16 semaines, objectif preprint mi-janvier | Rythme resserré assumé par l'auteur |
| 2026-09-01 | Poste attaquant | Kali comme VM VirtualBox (2 Go / 2 vCPU), tableau 4.1 | Kali conservé comme VM (pas de conteneur) | Outils déjà installés et maîtrisés par l'auteur ; investissement à préserver |
| 2026-09-01 | Environnement de test | Metasploitable2 mentionné dans l'inventaire initial de la VM | Metasploitable2 désinstallé | Hors périmètre : cible des attaques réseau génériques, pas des serveurs MCP |
| 2026-09-01 | Exécution du labo | Tableau 4.1 suppose une machine 16-32 Go RAM permettant l'exécution simultanée de tous les rôles | **Modèle séquentiel en deux phases** (voir ci-dessous) sur machine 7.2 Go RAM réelle | Contrainte matérielle réelle ; s'appuie sur le protocole de reproductibilité déjà prévu section 5.4 (capture PCAP + rejeu) |

## Modèle d'exécution séquentiel (semaine 1-2)

Contrainte matérielle réelle : hôte Ubuntu 7.2 Go RAM / 4 cœurs, VM Kali fixe à 2.3 Go.
Le tableau 4.1 du mémoire suppose un total de ~14 Go pour une exécution simultanée de tous
les rôles — non réalisable ici. Le protocole de reproductibilité (section 5.4) prévoit déjà la
capture de sessions (PCAP, export Neo4j, journal d'alertes), ce qui permet de découpler
dans le temps la génération d'attaque et l'analyse, sans changer la méthodologie :

- **Phase Attaque** : VM Kali allumée. Stack Docker éteinte ou réduite au strict nécessaire
  (capture réseau). Trafic capturé en PCAP.
- **Phase Analyse** : VM Kali éteinte. Stack Docker complète allumée (Neo4j, analyseur,
  Wazuh, dashboard). Rejeu du PCAP capturé.

## État de l'environnement au 2026-09-01

- Metasploitable2 : désinstallé (VirtualBox)
- Conteneurs Docker de test obsolètes : supprimés (conservé : `excellence-cyber-srv`)
- Espace disque : 244 Go disponibles sur 457 Go
- Squelette `docker-compose.yml` créé : réseau isolé `mcp-sentinel-net` + service Neo4j
  (limite 1 Go RAM)
- **À faire (prochaines étapes)** : sélection/build des serveurs MCP cibles (1 correct +
  2-3 vulnérables reproduisant les CVE du tableau 3.2) ; ajout du service `analyzer` ;
  dimensionnement et ajout de la stack Wazuh (étape séparée, jamais simultanée avec Kali)
