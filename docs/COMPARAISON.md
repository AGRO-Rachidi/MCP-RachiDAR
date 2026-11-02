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

## Synthèse

| Critère | Suricata + ET Open | Zeek générique | MCP-SENTINEL | Scanner actif |
|---------|--------------------|----------------|--------------|----------------|
| Paradigme | passif, signatures | passif, enveloppe | passif, conscient de MCP | actif, interroge |
| Conscient de MCP | règles par CVE/produit | non | oui (source de règles unique) | oui |
| Détecte l'exposition générique (serveur MCP sans auth) | non | non | oui | oui s'il connaît le serveur |
| Détecte l'exploit armé d'un produit connu | oui (si signature) | non | non (voit l'exposition, pas la chaîne) | selon l'outil |
| Voit un serveur éphémère / inconnu | oui si sur le fil | oui si sur le fil | oui si sur le fil | non s'il n'est pas dans sa liste ou déjà éteint |
| Intrusif (connexions vers les serveurs) | non | non | non | oui |
| Besoin d'un corpus de règles tenu à jour | oui | non | non (règles de protocole) | selon l'outil |

Conclusion : les approches sont complémentaires. Un SOC qui a déjà Suricata et
Zeek ne détecte PAS, avec ces seuls outils, un serveur MCP exposé sans
authentification ou négociant une version obsolète ; il attrape seulement
l'exploit armé d'un produit pour lequel une signature existe. MCP-SENTINEL ajoute
la couche manquante (sémantique MCP générique, en passif, sans se connecter aux
serveurs) à un coût d'intégration faible : un paquet Zeek, ou une sonde PCAP.
