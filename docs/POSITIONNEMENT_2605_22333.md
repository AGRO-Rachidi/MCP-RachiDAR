# Positionnement face à arXiv:2605.22333 (Zhou et al., Fudan)

Demande du superviseur (2026-12-03, point 7) : citer, lire en entier, expliquer la
différence avec la surveillance continue d'un réseau d'entreprise.

**Référence** : Huijun Zhou, Xiaohan Zhang, Haozhe Zhang, Haoyang Zhang, Mi Zhang,
Min Yang. « A First Measurement Study on Authentication Security in Real-World Remote
MCP Servers ». arXiv:2605.22333v1 [cs.CR], 21 mai 2026, 15 pages.
DOI 10.48550/arXiv.2605.22333. Université Fudan (et Central South University pour un
auteur).

**Statut de lecture (2026-12-03)** : texte HTML de la v1 lu MOT À MOT du résumé à la
section éthique (sections I à VIII) ; fin de la bibliographie (références 8 à 50)
lue seulement par résumé ; PDF non exploitable (texte compressé). Aucune annexe dans
le HTML ; le PDF compte 15 pages, comme annoncé (pas d'annexe séparée, déduit et non lu).

## Ce que fait leur travail

- **Une mesure ponctuelle sur Internet**, pas une surveillance : découverte de
  serveurs MCP publics par FOFA et Shodan (28 715 candidats, 7 973 serveurs actifs
  confirmés par une requête initialize), puis audit OAuth d'un sous-ensemble de
  **119 serveurs** à enregistrement dynamique de clients.
- **Leur « passif »** n'est pas une sonde réseau : c'est l'interception, par Burp
  Suite, du trafic de LEUR PROPRE client (VS Code Copilot), dans une extension de
  OAuthScan. Les contrôles passifs (PKCE, paramètre state) lisent ces échanges.
- **Leur « actif »** envoie des requêtes MODIFIÉES aux serveurs publics (redirect_uri
  piégé, client_id falsifié, PKCE rétrogradé, rejeu de code d'autorisation...).
- **Ce qu'ils évaluent** : 9 failles de l'AUTORISATION OAuth (enregistrement dynamique,
  autorisation déléguée, PKCE, page de consentement, redirection ouverte, state, rejeu).
  Toutes les failles signalées ont été vérifiées à la main ; neuf CVE attribuées.
- **Hors de leur périmètre, écrit par eux** : les réseaux internes d'entreprise
  (« do not access non-routable enterprise-internal networks »). Rien sur Zeek,
  Suricata, PCAP, SIEM, politique d'autorisation, serveurs non déclarés, révision
  2026-07-28 du protocole (leur spécification la plus récente est 2025-11-25).

## Différence avec MCP-SENTINEL

| | Zhou et al. (2605.22333) | MCP-SENTINEL |
|---|---|---|
| Question posée | l'OAuth des serveurs MCP **publics** est-il bien implémenté ? | quels serveurs MCP **existent et sont utilisés** dans MON réseau, et comment sont-ils exposés ? |
| Terrain | Internet (serveurs publics trouvés par moteurs de recherche) | réseau interne d'une entreprise (y compris non routable) |
| Durée | mesure ponctuelle | surveillance **continue** (Zeek en direct) et analyse de captures |
| Trafic lu | celui de leur propre client, intercepté par un proxy de test | celui de **tous** les clients et serveurs du segment observé, sans rien installer sur eux |
| Action sur les serveurs | requêtes modifiées (tests actifs d'attaque OAuth) | aucune en mode passif ; sonde active en LECTURE SEULE, optionnelle |
| Ce qui est jugé | profondeur du flux OAuth (9 failles) | existence et usage : absence d'authentification, rebinding DNS, désynchronisation, versions, connectivité sortante, serveur non déclaré ; constats pour le SOC (Sigma, Wazuh) |
| Gouvernance | aucune | politique déclarative de l'entreprise (serveurs, outils, versions autorisés) |

**Complémentarité** : leur point de départ (40,55 % des 7 973 serveurs publics sans
authentification ; failles OAuth dans les 119 serveurs testés) motive notre
détection de l'absence d'authentification VUE SUR LE FIL à l'intérieur d'un réseau,
là où ni Shodan ni FOFA ne voient. En sens inverse, notre outil ne vérifie PAS la
qualité d'un flux OAuth (PKCE, state, enregistrement dynamique) : il note seulement
la présence ou l'absence d'authentification, et, avec la sonde active, la présence
des métadonnées RFC 9728. Un SOC qui veut auditer la profondeur OAuth d'un serveur
interne trouvera chez eux la méthode ; nous ne la reprenons pas.

## Points relevés dans leur texte (à ne pas reprendre sans vérifier)

- Le résumé parle de « 119 testable real-world OAuth-enabled MCP servers », alors que
  le tableau III en fait un sous-ensemble des serveurs à enregistrement dynamique.
- Les mesures d'atténuation citent 67,5 % de serveurs acceptant des requêtes sans
  PKCE, contre 68,1 % (81 sur 119) dans les résultats : écart non expliqué.
- Leur outil n'est pas annoncé comme publié.

## Phrase proposée pour l'article (à relire par AGRO)

« Zhou et al. [x] measure the authentication of publicly reachable MCP servers found
through Internet search engines, combining interception of their own client's
traffic with active OAuth mutation tests; they explicitly exclude enterprise-internal
networks. MCP-SENTINEL addresses the complementary setting: continuous, passive
monitoring of an organisation's own network, where servers are not indexed by
Internet search engines and where the SOC must also discover undeclared servers and
apply its own policy. »
