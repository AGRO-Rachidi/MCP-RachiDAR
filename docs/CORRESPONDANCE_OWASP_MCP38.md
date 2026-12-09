# Correspondance des détections avec l'OWASP MCP Top 10 et MCP-38

Demande du superviseur (2026-12-03, point 4). Pour chaque famille de détection de
MCP-SENTINEL : la ou les catégories de l'OWASP MCP Top 10 (2025) et les menaces de
la taxonomie MCP-38 qu'elle rend VISIBLES sur le réseau. « Visible » ne veut pas dire
« empêchée » : l'outil observe et signale, il ne bloque pas.

## Sources primaires (lues le 2026-12-03)

- **OWASP MCP Top 10 (2025)** : dépôt officiel github.com/OWASP/www-project-mcp-top-10
  (dossier 2025, titres des 10 fichiers ; fiche MCP09 lue en entier) et
  owasp.org/www-project-mcp-top-10/ (titres concordants).
- **MCP-38** : Yi Ting Shen, Kentaroh Toyoda, Alex Leung (Vulcan Research), « MCP-38: A
  Comprehensive Threat Taxonomy for Model Context Protocol Systems (v1.0) »,
  arXiv:2603.18063v1, 18 mars 2026. Table 3 (« MCP-38 full threat definitions »,
  pages 6 à 8 du PDF) lue sur le PDF. Le reste de l'article (49 pages) n'a pas été lu
  en entier.

Rappel des catégories OWASP citées : MCP02 Privilege Escalation via Scope Creep ;
MCP04 Software Supply Chain Attacks & Dependency Tampering ; MCP07 Insufficient
Authentication & Authorization ; MCP08 Lack of Audit and Telemetry ; MCP09 Shadow MCP
Servers.

## Correspondance

| Détection de MCP-SENTINEL (constats et règles Sigma) | OWASP MCP Top 10 | MCP-38 | Nature du lien |
|---|---|---|---|
| Serveur non déclaré (`SERVEUR_NON_DECLARE`) ; usage d'un MCP externe (`MCP_EXTERNE_UTILISE`) | **MCP09** Shadow MCP Servers | **MCP-18** Shadow MCP Servers | direct : la fiche MCP09 recommande des sondes réseau passives qui reconnaissent le trafic MCP |
| Accès sans authentification (`AUTH_ABSENTE`, `ACCES_SANS_AUTH`) | **MCP07** Insufficient Authentication & Authorization | **MCP-01** Identity Spoofing / Improper Authentication ; **MCP-29** Protocol Gaps / Weak Transport Security (« absence of [...] authentication headers ») | direct pour l'absence ; la QUALITÉ d'une authentification présente n'est pas jugée |
| Inventaire des outils exposé sans authentification (`INVENTAIRE_OUTILS_EXPOSE`) | MCP07 | **MCP-34** Tool Manifest Reconnaissance | direct |
| Rebinding DNS, y compris par SNI en HTTPS (`REBINDING_DNS`, `REBINDING_SNI`, `TENTATIVE_REBINDING`) ; noms d'hôte multiples (`HOTES_MULTIPLES`) | MCP07 (contournement de la confiance accordée à l'hôte local ; lien indirect) | **MCP-31** MCP Endpoint / DNS Rebinding | direct pour MCP-38 ; aucune catégorie OWASP dédiée |
| Désynchronisation en-tête et corps, révision 2026-07-28 (`DESYNC_EN_TETE_CORPS`, `TENTATIVE_DESYNC`) | aucune catégorie directe | **MCP-29** Protocol Gaps / Weak Transport Security (partiel) | partiel : menace propre à la révision 2026-07-28, postérieure aux deux référentiels |
| Version de protocole obsolète (`VERSION_PROTOCOLE_OBSOLETE`) | aucune catégorie directe | MCP-29 (partiel) | partiel |
| Version vulnérable connue d'un serveur (`VERSION_VULNERABLE_CONNUE`, OSV) | **MCP04** Software Supply Chain Attacks & Dependency Tampering (partiel) | **MCP-26** Supply Chain Compromise (partiel) | partiel : une version vulnérable n'est pas un paquet malveillant |
| Outil non autorisé par la politique (`OUTIL_NON_AUTORISE`, `OUTIL_INTERDIT_EXECUTE`) | **MCP02** Privilege Escalation via Scope Creep | **MCP-05** Excessive Permissions / Overexposure | direct, au sens de la politique de l'entreprise |
| Connectivité sortante non déclarée (`CONNECTIVITE_SORTANTE_NON_DECLAREE`) ; scénario « confused deputy » (règle Sigma `mcp_confused_deputy`) | aucune catégorie directe | **MCP-32** Unrestricted Network Access & Lateral Movement ; **MCP-04** Privilege Escalation & Confused Deputy | direct pour MCP-38 |
| Fréquence anormale (`FREQUENCE_ANORMALE`) | aucune catégorie directe | **MCP-33** Resource Exhaustion / Denial of Wallet (partiel) | partiel : rafale observée, pas le coût |
| Serveur remplacé à la même adresse (`SERVEUR_REMPLACE`, identité par certificat) | MCP09 (partiel) | MCP-01 (partiel) ; **MCP-16** Rug Pull / Dynamic Behavior Change (partiel) | partiel : un changement d'identité est vu, pas un changement de comportement à identité égale |
| L'outil dans son ensemble : journal continu de l'usage MCP, constats, Sigma et Wazuh | **MCP08** Lack of Audit and Telemetry | **MCP-38** Invisible Agent Activity / No Observability | direct : c'est le manque que l'outil comble côté réseau |

## Ce que MCP-SENTINEL ne couvre pas

Les menaces portées par le CONTENU (descriptions d'outils, invites, données renvoyées)
et par le raisonnement de l'agent ne se voient pas sur le fil sans comprendre ce
contenu :
- OWASP : MCP01 (secrets et jetons), MCP03 (empoisonnement d'outil), MCP05 (injection
  de commande), MCP06 (injection d'invite), MCP10 (injection de contexte et
  sur-partage) ;
- MCP-38 : catégories I (MCP-10 à MCP-15, empoisonnement et usurpation de noms
  d'outils), II (MCP-07, MCP-08, MCP-09, MCP-17, MCP-19, MCP-20, MCP-37), IV
  (MCP-21 à MCP-23, MCP-35, MCP-36), ainsi que MCP-02, MCP-03, MCP-06, MCP-24, MCP-25,
  MCP-27, MCP-28 et MCP-30 (stdio, sans trafic réseau).

Ces menaces relèvent des scanners de contenu, des passerelles qui déchiffrent et des
détecteurs sur poste (docs/VEILLE_2026-12.md) : complémentarité, pas concurrence.

## Limites de cette correspondance

- Correspondance établie par l'auteur de MCP-SENTINEL, non validée par les auteurs des
  référentiels.
- Les deux référentiels sont antérieurs à la révision 2026-07-28 du protocole : la
  désynchronisation en-tête et corps n'y a pas de catégorie propre.
- « Partiel » signale qu'une seule facette de la menace est visible sur le réseau.
