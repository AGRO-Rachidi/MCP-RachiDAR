# Fiche technique : mcp-rachidar-corpus-v1 (version 1.3)

Fiche rédigée selon le modèle « Datasheets for Datasets » (T. Gebru et al.,
Communications of the ACM, 64(12), 2021 ; arXiv:1803.09010). Les sept
rubriques du modèle sont reprises. Historique des versions : `CHANGELOG.md`.

## 0. Rôle : jeu de DÉVELOPPEMENT

Ce corpus (v1.1) est le **jeu de développement** de MCP-RachiDAR : les règles,
les seuils et le paquet Zeek ont été calibrés et mis au point dessus. Les
scores obtenus sur lui (48/48) sont donc une **validation fonctionnelle**, pas
une preuve de généralisation. Pour mesurer la généralisation, un **jeu de test
tenu à l'écart** a été constitué séparément (M5.1), à partir de scénarios
rédigés par un agent qui n'a pas vu l'implémentation, et la détection a été
**gelée** (tag git `gel-detection-m5`) avant de le capturer. Voir
`test-aveugle/` et `docs/EVALUATION.md`.

Depuis, deux ajouts (CHANGELOG) : v1.2 et v1.3 apportent le dossier
`negatifs-difficiles/` : des logiciels tiers réels (geth, rqlite, CouchDB) et
des protocoles proches (A2A, LSP) qui parlent JSON ou JSON-RPC 2.0 sans être du
MCP, pour compter les faux positifs sur les cas les plus confusables. Trafic
produit par nous ; vérité terrain : aucun serveur MCP.

Puis (missions 7 et 7-bis) : v1.4 ajoute `clients-reels/`, des sessions
produites par de VRAIS clients officiels (SDK TypeScript 1.23.0, SDK Python
`mcp` 2.3.0) et non plus forgées par nous ; v1.5 y ajoute du vrai trafic de la
révision 2026-07-28 (client Python haut niveau `mcp.Client`) ; v1.6 régénère
tous les journaux Zeek avec le paquet corrigé, ceux des captures principales
étant restés, depuis la v1.1, antérieurs à l'extraction de la version portée
par le `_meta` (le verdict n'en était pas changé). Les flux d'ATTAQUE (Host
usurpé, désynchronisation) restent forgés : un client légitime ne les émet pas.

## 1. Motivation

- **Pourquoi ce jeu de données ?** Pour évaluer la détection réseau des
  serveurs MCP (Model Context Protocol) vulnérables ou non conformes, il faut
  du trafic MCP réel et étiqueté. À notre connaissance (voir
  `docs/ETAT_DE_L_ART.md` du dépôt), aucun jeu de données public ne fournit
  de captures MCP avec vérité terrain par flux, couvrant les deux époques du
  protocole (poignée de main `initialize` et révision 2026-07-28 sans état).
- **Quel manque comble-t-il ?** Il permet de rejouer, et de comparer à
  d'autres outils, la validation fonctionnelle de MCP-RachiDAR : sonde PCAP,
  sonde Zeek, politique déclarative. La v1.1 ajoute le rejeu réel de
  CVE-2025-49596 (MCP Inspector).
- **Qui l'a créé ?** Le projet MCP-RachiDAR (Rachidi Tchêgoun AGRO), le
  2026-10-24.
- **Financement :** aucun.

## 2. Composition

- **Contenu :** quatre captures réseau au format PCAP (environ 100 Ko au
  total), leurs journaux Zeek et un fichier d'étiquettes.

| Capture | Époque du protocole | Cibles | Octets | Paquets | Connexions TCP | Flux MCP étiquetés |
|---------|---------------------|--------|--------|---------|----------------|--------------------|
| `heritee-sans-etat.pcap` | héritée, 2025-06-18, sans session | SDK TypeScript 1.23.0 (vulnérable CVE-2025-66414) et 1.24.0 (témoin) | 24 432 | 160 | 16 | 16 |
| `heritee-session-pinot.pcap` | héritée, 2025-06-18, `Mcp-Session-Id` | mcp-pinot-server 3.0.1 (vulnérable CVE-2026-49257) et faux Pinot | 27 987 | 106 | 8 | 6 |
| `moderne-2026-07-28.pcap` | moderne, 2026-07-28 | SDK Python mcp 2.3.0 (conforme) et cible non conforme minimale | 35 555 | 218 | 18 | 18 |
| `heritee-inspector-cve-2025-49596.pcap` | héritée, proxy Inspector (port 6277) | MCP Inspector 0.13.0 (vulnérable CVE-2025-49596) et 0.14.1 (témoin) | 11 286 | 80 | 8 | 8 |

  Total : 48 flux MCP étiquetés. Les 2 connexions non étiquetées de la
  capture pinot sont le relais de mcp-pinot vers le faux serveur Pinot (HTTP
  non MCP, preuve du confused deputy) ; une sonde MCP ne doit rien y signaler.
  Dans la capture Inspector, les flux `controle_cve_http` (ouverture de
  transport `GET /sse`) ne sont pas du JSON-RPC : aucune alerte MCP n'y est
  attendue ; ils documentent le contraste de codes HTTP (500 côté vulnérable,
  401 côté corrigé).
- **Une instance = un flux TCP** (une requête HTTP et sa réponse), identifié
  par `capture`, `ip_client`, `port_client`.
- **Étiquettes (`etiquettes.csv`) :** scénario, cible et rôle (vulnérable,
  témoin, conforme, non conforme), code HTTP réellement renvoyé, classe
  (`sain`, `exposition_sans_auth`, `attaque_rebinding`, `benin_host_interne`,
  `attaque_confused_deputy`, `attaque_desync`, `outil_hors_politique`,
  `version_heritee`, `controle_cve_http`), CVE ou scénario, alertes attendues sans politique et
  avec la politique `policy/mcp_autorises.yml` du dépôt.
- **Journaux Zeek (`zeek/<capture>/`) :** produits par Zeek 9.0.0 : 
  `http_standard.log` (Zeek sans paquet), `http.log` (avec le paquet
  `zeek-mcp-rachidar`), `conn.log`.
- **Répartition des classes :** volontairement équilibrée pour couvrir chaque
  règle. Elle ne reflète PAS la prévalence réelle, où les attaques sont rares.
- **Données personnelles ou sensibles :** aucune. Adresses IP privées d'un
  réseau Docker de laboratoire ; le jeton d'authentification est factice
  (`jeton-factice-du-labo`) ; les outils et données sont fictifs.
- **Complétude :** toutes les connexions des fenêtres de capture sont
  présentes (vérifié dans `conn.log`). Au premier essai de capture, une
  capture avait démarré trop tard et manqué 4 connexions : le script attend
  désormais que tcpdump soit prêt, et ces essais ne font pas partie du corpus.

## 3. Collecte

- **Comment :** des requêtes MCP réelles sont envoyées par un client
  `curlimages/curl:8.10.1` à de vrais serveurs MCP, dans des conteneurs
  Docker sur un réseau isolé (`mcp-sentinel-net`). `tcpdump` 4.99.4 (image
  `alpine:3.20.3`) est attaché à l'espace réseau de chaque cible, sans
  privilège administrateur. Les captures de chaque cible sont fusionnées par
  horodatage, octets recopiés sans modification (`scripts/fusionner_pcap.py`).
- **Ce qui est réel :** piles TCP, serveurs (SDK officiels et paquet PyPI
  publié pour mcp-pinot), réponses, codes HTTP, horodatages, journaux Zeek.
- **Ce qui est généré par nous :** le choix et l'ordre des requêtes, ainsi
  que la cible non conforme minimale (écrite par nous pour incarner le
  comportement que la spécification interdit). **Ce n'est pas du trafic
  d'entreprise.**
- **Période :** le 2026-10-24, trois fenêtres de 2,4 à 7,1 secondes.
- **Éthique :** aucun humain observé, aucun hôte externe contacté ; le nom
  `evil.attacker.example` n'est qu'une valeur d'en-tête (domaine réservé
  `.example`, jamais résolu).

## 4. Prétraitement, nettoyage, étiquetage

- **Aucun prétraitement** des paquets (ni anonymisation, ni filtrage autre
  que le filtre de capture par port).
- **Étiquetage :** écrit par les scripts de génération, au moment où chaque
  requête est envoyée, avec le port source TCP renvoyé par curl. Il est donc
  **indépendant des sondes évaluées** : aucune étiquette ne dérive d'une
  sortie de MCP-RachiDAR.
- **Limite de l'étiquetage :** les « alertes attendues » découlent de la
  définition des règles de MCP-RachiDAR. Elles mesurent la conformité d'une
  sonde à ces règles, pas la justesse des règles elles-mêmes. Exemple
  assumé : la classe `benin_host_interne` est bénigne, mais la règle de base
  lève `REBINDING_DNS` (faux positif connu, corrigé par la politique).

## 5. Usages

- **Prévus :** validation fonctionnelle et non-régression de sondes MCP ;
  comparaison de sondes (PCAP contre Zeek) ; démonstration et enseignement.
- **Déconseillés :** présenter des chiffres de détection obtenus sur ce
  corpus comme une performance en conditions réelles. Le trafic est de
  laboratoire, peu volumineux et choisi par nous : il ne contient ni bruit de
  fond d'entreprise, ni diversité de clients, ni attaques inédites.
- **Résultats de référence (validation fonctionnelle, 2026-10-24,
  recalculables par `python3 scripts/evaluer_corpus.py`) :**

  | Sonde | Sans politique | Avec politique |
|-------|----------------|----------------|
| Analyseur PCAP | 48/48 | 48/48 |
| Zeek + zeek-mcp-rachidar | 48/48 | 48/48 |

Depuis la v1.1, le paquet Zeek lit le nom de l'outil et la version du corps
d'un `initialize` : Zeek atteint la même conformité que la sonde PCAP, sans
écart. Détails et limites intrinsèques de Zeek (contenu des réponses,
trafic chiffré) : `docs/ZEEK.md`, `docs/DESYNC.md`.

## 6. Distribution

- **Où :** dans le dépôt MCP-RachiDAR, dossier `datasets/mcp-rachidar-corpus-v1/`.
- **Licence :** Creative Commons Attribution 4.0 International (CC BY 4.0),
  texte officiel dans `LICENSE`. Le code du dépôt est sous Apache-2.0.
- **Intégrité :** empreintes SHA-256 de chaque fichier dans `SHA256SUMS`
  (`sha256sum -c SHA256SUMS`).

## 7. Maintenance

- **Responsable :** le mainteneur du dépôt MCP-RachiDAR (contact via GitHub).
- **Versions :** toute modification produit une nouvelle version
  (`mcp-rachidar-corpus-v2`, ...) ; la v1 n'est pas modifiée après
  publication.
- **Régénération :** `bash generer.sh` (les ports clients et horodatages
  changent d'une exécution à l'autre, pas les alertes attendues).
- **Contributions :** des captures tierces, consenties et anonymisées,
  seraient la suite la plus utile (voir `docs/PROPOSITION_EVALUATION.md`).
