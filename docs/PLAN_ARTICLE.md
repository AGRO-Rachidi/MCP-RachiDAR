# Plan de l'article (version du 2026-12-10)

Rédaction en ANGLAIS (exigence d'arXiv depuis le 11 février 2026), du 11 au 18
décembre ; une section à la fois, relue en français par AGRO avant la suivante.
Sources de cadrage : consignes du superviseur du 2026-12-08 et du 2026-12-09
(FEUILLE_DE_ROUTE.md), revue adverse (docs/REVUE_ADVERSE_GEL.md). Base du code :
tag v0.10-article. Fichiers LaTeX : article/.

Règles d'écriture
- Toute affirmation de primauté : « to our knowledge ».
- Les 6 nuances de la revue adverse sont OBLIGATOIRES, là où l'affirmation apparaît.
- Chaque chiffre renvoie à une mesure du dépôt ; scores A et B quand il y en a.
- Séparer validation fonctionnelle (trafic de laboratoire) et évaluation (trafic tiers,
  ressources, robustesse). Distinguer toujours trafic généré par nous et trafic tiers.
- Comparaisons : qualitatives seulement entre plateformes différentes (pas de « better
  than ») ; formulation imposée pour Suricata : « no evaluated tool covers these risk
  classes », en disant que le corpus a été construit autour de nos classes.
- Aucun tiret cadratin. Auteur : AGRO Tchêgoun Rachidi. Déclaration d'IA : article/AI_DISCLOSURE.txt,
  mot pour mot (seul « Section X » est remplacé par le numéro de la section du test à
  l'aveugle).

Titre de travail : « Passive Network Detection and Governance of Shadow and Vulnerable
MCP Servers for Resource-Constrained SOCs ».

## Résumé
Brouillon : docs/ARTICLE_TITRE_RESUME.md (à réaligner sur les nuances).

## 1. Introduction
- Contexte : les agents IA atteignent les outils internes par MCP ; le SOC n'a ni le
  code ni l'agent, il a le réseau ; serveurs fantômes (OWASP MCP09, MCP-38 MCP-18) et
  serveurs exposés (Zhou et al. : 3 233 des 7 973 serveurs publics sans authentification ;
  Padilla : serveurs éphémères).
- Manque : détecteurs sur poste (2611.12377, ADR), passerelles commerciales (Cloudflare),
  mesures ponctuelles d'Internet (2605.22333, 2608.00150) : aucune surveillance passive
  et ouverte du réseau interne, à notre connaissance.
- Quatre contributions et les artefacts.
- Résultats principaux en une phrase chacun, avec leurs nuances.
- Plan de l'article.

## 2. Contexte : MCP et ses deux époques
- JSON-RPC 2.0 sur HTTP (Streamable HTTP) ; révisions jusqu'à 2025-11-25 (session,
  initialize) et 2026-07-28 (sans état, en-têtes MCP-Protocol-Version, Mcp-Method,
  Mcp-Name, server/discover).
- Ce qu'un observateur réseau peut voir de chaque époque.
- Sources : docs/REFERENCES.md (spécification), docs/DESYNC.md.

## 3. Travaux connexes
- Taxonomies et référentiels : MCP-38, OWASP MCP Top 10, NSA (CSI de mai 2026).
- Mesures d'Internet : Padilla (2608.00150), Zhou et al. (2605.22333).
- Poste : Canale et Soulis (2611.12377), ADR (2605.17380).
- Passerelle : Cloudflare Gateway.
- Analyse de contenu : scanners (MCP-Scan et autres).
- Positionnement et tableau qualitatif poste, passerelle, réseau.
- Sources : docs/ETAT_DE_L_ART.md, docs/VEILLE_2026-12.md, docs/COMPLEMENTARITE.md,
  docs/POSITIONNEMENT_2605_22333.md, docs/CORRESPONDANCE_OWASP_MCP38.md.

## 4. Modèle de menace et objectifs
- Attaquant interne ou page web piégée ; serveurs mal configurés, vulnérables, non
  conformes, non déclarés ; défenseur passif, sans agent, éventuellement sans
  déchiffrement TLS ; placement de la sonde (vu, partiel, invisible).
- Correspondance OWASP et MCP-38 (12 menaces sur 38 visibles).
- Sources : docs/MODELE_DE_MENACE.md, docs/CORRESPONDANCE_OWASP_MCP38.md.

## 5. Conception de MCP-RachiDAR
- Deux sondes passives (PCAP, paquet Zeek), journal de proxy ; règles en source unique ;
  politique déclarative ; graphe ; constats ; Sigma et Wazuh.
- Contribution 2 : désynchronisation en-tête et corps.
- Contribution 3 : modèle par constats et principe en trois cas.
- Découverte hybride : sonde active en lecture seule, inventaire de poste (osquery), fusion.
- Minimisation des données.
- Sources : README.md, docs/ARCHITECTURE.md, docs/ZEEK.md, docs/SEVERITE.md,
  docs/SONDE_ACTIVE.md, docs/INVENTAIRE_POSTE.md, docs/FUSION.md.

## 6. Méthodologie
- Laboratoire isolé ; cibles vulnérables et témoins ; vrais clients officiels ; vérité
  terrain indépendante (port source) ; versions et images figées ; scores A et B.
- Test à l'aveugle (section citée par la déclaration d'IA : écrit par un agent IA séparé).
- Sources : datasets/mcp-rachidar-corpus-v1/DATASHEET.md, docs/EVALUATION.md (M5.1).

## 7. Évaluation
1. Validation fonctionnelle : corpus 48/48 (PCAP et Zeek, avec et sans politique) ; test
   à l'aveugle.
2. Faux positifs sur trafic tiers antérieur à MCP : défauts révélés par CTU-Normal-32
   corrigés ; CTU-Normal-23 à 0 du premier coup.
3. Débit : Zeek avec notre paquet, environ 175 Mb/s EN REJOUANT une capture sur UNE
   machine ; surcoût du paquet non mesurable (NUANCE obligatoire).
4. Contribution 3 : volumes avant et après ; non-régression 33 signalés, 0 perdu ; parcours
   OAuth : zéro constat d'authentification, et zéro constat au total SEULEMENT si le
   serveur est déclaré (NUANCE obligatoire).
5. Contribution 4 : couverture par situation, analyse de sensibilité (le passif perd sur un
   serveur sans trafic : 0 % contre 61,3 % pour l'actif au pas T), hypothèses énoncées.
6. Conformité des implémentations tierces (dix serveurs du registre).
7. Robustesse : banc d'évasion ; fuzzing (180 000, 210 000 puis 260 000 cas, 15 défauts corrigés).
- Sources : docs/EVALUATION.md, docs/PERFORMANCES.md, docs/EXP_EPHEMERITE.md,
  docs/COUVERTURE.md, docs/SERVEURS_TIERS.md, docs/BANC_EVASION.md, docs/FUZZING.md.

## 8. Constats annexes
1. Un proxy qui réécrit le Host neutralise la protection du serveur contre le rebinding
   (nginx, Envoy ; scores A et B).
2. Exposition à l'empoisonnement du registre (risque raisonné, pas observé).
3. Versions annoncées inexactes : 2 serveurs tiers sur 8 (« inaccurate », pas « lying »).
4. [RETIRÉ le 2026-12-11 : constat FAUX, docs/CONFORMITE.md.] Les deux SDK officiels refusent
   la désynchronisation.
5. Évasion par imbrication profonde : SDK TypeScript 1.23.0 exécute ; SDK Python 2.3.0
   refuse (versions citées).
- Sources : docs/DEPLOIEMENT_PROXY.md, docs/REGISTRE_MCP.md, docs/EVALUATION.md (9B.1),
  docs/SIGNALEMENTS/, docs/FUZZING.md.

## 9. Sécurité de l'outil lui-même
- Auto-pentest A 9/12, B 0/12 ; déploiement A 4/25, B 24/25 ; chaîne A 0/10, B 10/10 ;
  fuzzing. Grilles écrites par nous : le dire.
- Sources : docs/SECURITE_TABLEAU_DE_BORD.md, docs/DURCISSEMENT_DEPLOIEMENT.md,
  docs/CHAINE_APPROVISIONNEMENT.md, docs/FUZZING.md, docs/MODELE_DE_MENACE_OUTIL.md.

## 10. Limites et menaces à la validité (liste OBLIGATOIRE)
Trafic de laboratoire ; test à l'aveugle écrit par une IA ; TLS sans terminaison ;
stdio seulement avec un agent de poste ; serveur sans trafic invisible au passif ;
petits effectifs ; identité déclarative ; perte de MCP Inspector 0.13.0 ; un seul
matériel ; sévérités non validées par des analystes ; aucune relecture juridique ;
Zeek en root. Plus les nuances non encore placées ailleurs.
- Sources : docs/OBJECTIONS_RESTANTES.md, docs/REVUE_ADVERSE_GEL.md.

## 11. Éthique
Laboratoire isolé ; aucune cible externe ; serveurs tiers exécutés en réseau interne ;
minimisation ; divulgation responsable.

## 12. Conclusion et travaux futurs
Versions suivantes (SOAR, rapports, produit : missions 11 à 13), contournement de
passerelle, identité déclarative, collecte consentie.

## Déclaration d'assistance IA, disponibilité, remerciements
Déclaration : article/AI_DISCLOSURE.txt mot pour mot. Disponibilité : dépôt public,
tag v0.10-article, corpus.
