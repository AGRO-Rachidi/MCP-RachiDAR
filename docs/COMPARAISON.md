# Comparaison avec d'autres approches de détection (M7.2)

## But

Situer MCP-SENTINEL par rapport aux outils qu'un SOC emploie déjà, sans
tricher : mêmes captures, outils figés, lecture honnête de ce que chacun voit
et ne voit pas. On compare trois familles plus un paradigme différent :

1. un IDS à signatures (Suricata + jeu de règles ET Open) ;
2. Zeek SANS notre paquet (ce qu'un capteur Zeek générique voit déjà) ;
3. MCP-SENTINEL (nos deux sondes passives, conscientes de MCP) ;
4. un scanner MCP ACTIF open source (paradigme différent : il interroge le
   serveur au lieu d'observer le trafic).

Mesure faite sur le code de détection GELÉ (tag `v0.9.1-gel-article`) = score A.
Corpus : les 4 captures de `datasets/mcp-sentinel-corpus-v1/captures/`.

## Biais de construction (à lire avant les chiffres)

Le corpus a été construit autour de NOS classes d'alerte (absence
d'authentification, inventaire exposé, version obsolète, rebinding,
désynchronisation, outil non autorisé, serveur non déclaré). Un outil qui ne
cherche pas ces classes ne peut pas y marquer de points : le 0 sur 65 de
Suricata + ET Open est donc ATTENDU PAR CONSTRUCTION, et ne dit rien de la
qualité de Suricata sur ce pour quoi il est fait. La lecture correcte de cette
comparaison est : **aucun outil évalué ne couvre ces classes de risque**. Elle
ne permet PAS de dire que MCP-SENTINEL « surpasse » un outil, et ce document ne
le dit pas.

## Outils et versions figés

- Suricata 7.0.7 (image `jasonish/suricata:7.0.7`).
- Règles ET Open pour Suricata 7.0.7, instantané du 2026-11-02 (ET Open est une
  publication roulante ; on fige donc par empreinte). Archive
  `emerging.rules.tar.gz`, SHA-256
  `d5330ebe76cb36cfad3621f2d9c66d0d5894d55a8778dba1f6c21c99a777b035`,
  52803 règles chargées. HOME_NET = `172.20.0.0/16` (le sous-réseau du lab).
- Zeek 9.0.0, avec et sans le paquet `zeek-mcp-sentinel`.
- MCP-SENTINEL : `analyzer/mcp_fingerprint.py` (PCAP) et `analyzer/zeek_parser.py`
  (Zeek), politique `policy/mcp_autorises.yml`.

Reproduction : image et règles via `scripts/` et `mesures/m7.2-comparaison/`
(le détail de la commande Suricata est dans `docs/EVALUATION.md` et le script
de mesure).

## Résultat 1 : Suricata + ET Open

**0 alerte sur les 4 captures**, y compris la capture du scénario
CVE-2025-49596 (MCP Inspector).

Ce n'est PAS parce qu'ET Open ignore MCP : le jeu 2026 contient bien des règles
MCP, par exemple la signature de CVE-2025-49596 (sid 2063366, MCP Inspector SSE
RCE), de CVE-2026-33032 (nginx-ui) et de CVE-2026-27826 (Atlassian MCP SSRF).
Mais ces règles visent le **payload armé d'un produit précis**. La règle 2063366
cherche `GET /sse?...transportType=stdio&command=...&args=...` (l'injection de
commande qui réalise le RCE). Or notre capture rejoue l'**exposition** (accès
non authentifié : `GET /sse` et `POST /message` en 401/404/500), pas la chaîne
d'exploitation armée. La signature ne matche donc pas, à juste titre.

Lecture : un IDS à signatures attrape l'exploit connu d'un produit connu, écrit
après coup par un analyste. Il ne dit rien d'un serveur MCP simplement exposé,
d'un produit non couvert, ou d'une variante de l'attaque. C'est complémentaire
de MCP-SENTINEL, pas redondant.

## Résultat 2 : Zeek seul (sans notre paquet) contre MCP-SENTINEL

Même logique de détection, mais appliquée aux journaux d'un Zeek GÉNÉRIQUE
(`http_standard.log`, sans le paquet) plutôt qu'aux journaux enrichis
(`http.log`, avec le paquet). Comptes d'alertes, politique chargée :

| Capture | MCP-SENTINEL (PCAP = Zeek+paquet) | Zeek SANS notre paquet |
|---------|-----------------------------------|------------------------|
| heritee-sans-etat | AUTH_ABSENTE 8, INVENTAIRE 2, VERSION 16, REBINDING 3, SERVEUR_NON_DECLARE 1, HOTES_MULTIPLES 2 | REBINDING 3, SERVEUR_NON_DECLARE 1, HOTES_MULTIPLES 2 |
| heritee-session-pinot | AUTH_ABSENTE 5, INVENTAIRE 1, VERSION 6 | aucune |
| moderne-2026-07-28 | AUTH_ABSENTE 4, DESYNC 4, INVENTAIRE 2, OUTIL_NON_AUTORISE 1, VERSION 2, REBINDING 2, SERVEUR_NON_DECLARE 1, HOTES_MULTIPLES 2 | REBINDING 2, SERVEUR_NON_DECLARE 1, HOTES_MULTIPLES 2 |
| heritee-inspector-cve-2025-49596 | AUTH_ABSENTE 6, INVENTAIRE 2, VERSION 2, SERVEUR_NON_DECLARE 2 | SERVEUR_NON_DECLARE 2 |

Lecture : un Zeek générique voit l'enveloppe HTTP (hôte, IP, port, URI), donc il
retrouve les alertes qui n'en dépendent QUE : REBINDING_DNS (en-tête Host),
SERVEUR_NON_DECLARE et HOTES_MULTIPLES (IP:port). Il PERD en revanche toutes les
alertes de SÉMANTIQUE MCP, parce que le journal standard ne consigne ni le corps
JSON-RPC ni les en-têtes pertinents : AUTH_ABSENTE, INVENTAIRE_OUTILS_EXPOSE,
VERSION_PROTOCOLE_OBSOLETE, DESYNC_EN_TETE_CORPS, OUTIL_NON_AUTORISE
disparaissent. Le paquet `zeek-mcp-sentinel` sert exactement à récupérer ces
champs (version et nom d'outil tirés du corps, état d'authentification) et donc
ces détections. Pour mcp-pinot (une seule IP:port déclarée, trafic de session),
le Zeek générique ne lève RIEN du tout.

## Résultat 3 : scanner MCP actif (paradigme différent)

Outil : `snyk-agent-scan` v0.6.10 (l'ancien `mcp-scan` d'Invariant Labs,
Apache-2.0, installé par `pip install mcp-scan`). C'est un scanner ACTIF : il se
connecte aux serveurs MCP listés dans un fichier de configuration et énumère
leurs outils (`inspect`), puis vérifie ces outils (`scan`). Nous l'avons pointé
sur une cible du lab (serveur dnsrebind vulnérable), via une config déclarant
son URL.

Observations factuelles du run :

- L'outil AVERTIT qu'il DOIT contacter le serveur (« Agent Scan must contact MCP
  servers... remote servers make outbound network requests ») et demande un
  CONSENTEMENT explicite par serveur avant toute connexion. Nous avons consenti
  (cible du lab, autorisée).
- Après connexion, il a énuméré l'outil exposé : `echo`. Il a donc bien parlé
  au serveur (handshake MCP), là où nos sondes ne font qu'observer.
- `inspect` tourne en local ; le mode `scan` (vérification des outils) pousse
  des données vers le service Snyk : à considérer côté confidentialité pour un
  serveur sensible.

Lecture : un scanner actif établit un inventaire riche d'un serveur qu'il
CONNAÎT et qui est JOIGNABLE au moment du scan. Ses limites structurelles :
il faut lui fournir l'URL à l'avance (il ne découvre pas un serveur inconnu) ;
il ne voit rien d'un serveur déjà éteint (les serveurs MCP éphémères, mesurés en
M7.3, lui échappent) ; il se connecte réellement aux serveurs (intrusif, et il
faut pouvoir s'authentifier sur un serveur protégé). MCP-SENTINEL est l'inverse :
il ne se connecte à rien, mais il voit tout MCP qui PASSE sur le fil, y compris
un serveur qu'on n'avait pas déclaré et un serveur éphémère tant qu'il émet.

## Résultat 4 : tableau chiffré par outil et par cible (mission 7-bis, 7B.3)

Script : `python scripts/comparer_outils.py`. Sorties brutes versionnées dans
`docs/comparaison_7b3/`.

### Méthode de comptage (vérité terrain existante, rien d'ajouté)

- Corpus de référence : 4 captures, 48 flux étiquetés (`etiquettes.csv`),
  7 cibles. Toutes les détections AVEC la politique.
- Pour chaque flux (rattaché par le port client), on compare les TYPES d'alerte
  obtenus à la colonne `alertes_politique_attendues` :
  **VP** = type attendu et obtenu ; **FP** = type obtenu non attendu, ou marqué
  « (faux positif attendu) » dans les étiquettes (cas L08 : nom DNS interne
  légitime) ; **FN** = type attendu non obtenu. 65 types sont attendus au total.
- Les alertes de niveau serveur (SERVEUR_NON_DECLARE, HOTES_MULTIPLES), qui ne
  se rattachent à aucun flux, sont comptées à part, sans classement VP/FP.
- Ressources : temps mur et pic mémoire du moteur sur les 4 captures (cgroup du
  conteneur pour Suricata et Zeek, `/usr/bin/time` pour la sonde PCAP), un
  outil à la fois, sur la machine du labo (i5 de 2014). Ordres de grandeur : le
  pic du cgroup inclut le cache de fichiers, et le temps de Zeek est dominé par
  son démarrage (environ 7 s par capture). Précision ajoutée en M9.0 : ce pic
  du cgroup facture au PREMIER conteneur qui les charge le cache des captures
  et aussi les pages du binaire et des bibliothèques ; l'écart Zeek sans paquet
  (139 Mo, lancé en premier) contre Zeek avec paquet (96 Mo) en est très
  probablement un effet (non remesuré ; la mémoire réelle du processus Zeek est
  d'environ 160 Mo avec ou sans paquet, docs/PERFORMANCES.md, M9.0). Ne pas
  comparer les colonnes mémoire de ce tableau entre outils.

### Outils passifs, par outil

| Outil | Alertes émises | VP | FP | FN | Alertes de niveau serveur | Temps (s) | Pic mémoire (Mo) |
|---|---|---|---|---|---|---|---|
| Suricata 7.0.7 + ET Open | 0 | 0 | 0 | 65 | 0 | 169,6 | 633 |
| Zeek sans notre paquet (+ nos règles) | 13 | 4 | 1 | 61 | 8 | 28,1 | 139 |
| MCP-SENTINEL, Zeek + paquet | 74 | 65 | 1 | 0 | 8 | 27,2 | 96 |
| MCP-SENTINEL, sonde PCAP | 74 | 65 | 1 | 0 | 8 | 4,1 | 80 |

Rappel du biais de construction : ces 65 types attendus sont NOS classes
d'alerte. Le tableau montre qu'aucun outil évalué ne les couvre ; il ne classe
pas les outils entre eux.

Le faux positif unique de MCP-SENTINEL (et de Zeek générique) est le cas L08 sur
la cible corrigée non déclarée : REBINDING_DNS sur un nom DNS interne légitime,
déjà documenté et supprimé quand la politique déclare l'hôte.

### Outils passifs, par cible (VP / FP / FN)

| Cible | Flux | Suricata + ET Open | Zeek sans paquet | MCP-SENTINEL Zeek + paquet | MCP-SENTINEL PCAP |
|---|---|---|---|---|---|
| dnsrebind-patched | 8 | 0 / 0 / 14 | 1 / 1 / 13 | 14 / 1 / 0 | 14 / 1 / 0 |
| dnsrebind-vuln | 8 | 0 / 0 / 14 | 1 / 0 / 13 | 14 / 0 / 0 | 14 / 0 / 0 |
| inspector-patched | 4 | 0 / 0 / 5 | 0 / 0 / 5 | 5 / 0 / 0 | 5 / 0 / 0 |
| inspector-vuln | 4 | 0 / 0 / 5 | 0 / 0 / 5 | 5 / 0 / 0 | 5 / 0 / 0 |
| mcp-2026 | 9 | 0 / 0 / 8 | 1 / 0 / 7 | 8 / 0 / 0 | 8 / 0 / 0 |
| mcp-2026-nonconforme | 9 | 0 / 0 / 7 | 1 / 0 / 6 | 7 / 0 / 0 | 7 / 0 / 0 |
| pinot-vuln | 6 | 0 / 0 / 12 | 0 / 0 / 12 | 12 / 0 / 0 | 12 / 0 / 0 |

### Scanner actif snyk-agent-scan 0.6.10, par cible

Exécuté sur un réseau Docker INTERNE (sans accès Internet, vérifié), relié
seulement à la cible : tout reste local. Le scanner ne travaille pas par flux,
il ne produit donc pas de VP/FP comparables ; on rapporte ses constats.

| Cible | Mode | Constat | Temps (s) | Pic mémoire (Mo) |
|---|---|---|---|---|
| dnsrebind-vuln et mcp-2026 (un passage) | `inspect` | inventaire listé : `echo` ; `echo`, `lire_capteur` | 20,6 | 125 |
| pinot-vuln | `inspect` | inventaire listé : 15 outils, dont `read_query` et des outils d'écriture (`create_schema`, `update_table_config`...) | 8,2 | 74 |
| inspector-vuln (proxy, SSE) | `inspect` | « could not start server » : rien d'inventorié | 8,9 | 78 |
| dnsrebind-vuln et mcp-2026 | `scan` | aucune analyse : l'outil exige un compte Snyk (« set the SNYK_TOKEN environment variable ») | 9,2 | 74 |

### Ce que le scanner actif voit et que nous ne voyons pas

- **Le contenu de l'inventaire.** `inspect` liste tous les outils d'un serveur
  (et peut en lire descriptions et schémas). Notre sonde dit seulement QU'un
  inventaire a été exposé (INVENTAIRE_OUTILS_EXPOSE) et, sur un `tools/call`,
  le NOM de l'outil appelé ; elle ne journalise pas le contenu, par choix de
  minimisation des données.
- **Les serveurs sans trafic.** Un serveur que personne n'appelle est vu par le
  scanner s'il est dans sa liste, jamais par nous (mesuré en 7B.1).
- **Avec un compte Snyk (non mesuré)** : selon la description publique de
  l'outil (source secondaire consultée en M7.2, non vérifiée par nous),
  l'analyse en ligne cherche l'injection de consignes et l'empoisonnement dans
  les descriptions d'outils. Nous ne l'avons pas exécutée : elle envoie les
  métadonnées des serveurs au service Snyk, ce que notre règle « tout reste
  local » exclut.

### Ce que nous voyons et que le scanner actif ne voit pas

- **L'absence d'authentification n'est pas signalée par `inspect`**, alors
  qu'il s'est connecté sans aucun identifiant aux trois serveurs.
- **Le proxy MCP Inspector (CVE-2025-49596)** : le scanner n'a même pas pu le
  démarrer ; nos sondes détectent son exposition sur le trafic (5 VP sur 5).
- **Tout ce qui n'existe que dans le trafic** : rebinding DNS (Host usurpé),
  désynchronisation en-tête/corps, version de protocole obsolète, appel d'un
  outil non autorisé, serveur non déclaré, connectivité sortante. Un scanner qui
  interroge le serveur ne voit pas ce que les clients lui envoient.

## Synthèse

| Critère | Suricata + ET Open | Zeek générique | MCP-SENTINEL | Scanner actif |
|---------|--------------------|----------------|--------------|----------------|
| Paradigme | passif, signatures | passif, enveloppe | passif, conscient de MCP | actif, interroge |
| Conscient de MCP | règles par CVE/produit | non | oui (source de règles unique) | oui |
| Détecte l'exposition générique (serveur MCP sans auth) | non | non | oui | ne la signale pas (snyk-agent-scan `inspect` se connecte sans s'authentifier, sans le relever) |
| Détecte l'exploit armé d'un produit connu | oui (si signature) | non | non (voit l'exposition, pas la chaîne) | selon l'outil |
| Voit un serveur éphémère / inconnu | oui s'il reçoit du trafic | oui s'il reçoit du trafic | oui s'il reçoit du trafic | oui s'il est dans sa liste et vivant au passage, même sans trafic (voir EXP_EPHEMERITE.md) |
| Intrusif (connexions vers les serveurs) | non | non | non | oui |
| Besoin d'un corpus de règles tenu à jour | oui | non | non (règles de protocole) | selon l'outil |

Conclusion : les approches sont complémentaires. Aucun outil évalué (Suricata +
ET Open, Zeek générique, snyk-agent-scan) ne couvre les classes de risque
étudiées ici : un serveur MCP exposé sans authentification, négociant une
version obsolète, ciblé par un rebinding ou une désynchronisation. Ce constat
découle en partie du corpus, construit autour de ces classes (voir « Biais de
construction »). Chaque outil garde son domaine : Suricata attrape l'exploit
armé d'un produit pour lequel une signature existe ; le scanner actif inventorie
des serveurs connus, même inactifs ; MCP-SENTINEL observe la sémantique MCP sur
le trafic, sans se connecter aux serveurs, pour un coût d'intégration faible
(un paquet Zeek, ou une sonde PCAP). Recommandation : les combiner.
