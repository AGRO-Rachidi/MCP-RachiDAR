# Tableau final de couverture (M9.5)

Pour chaque situation de déploiement d'un serveur MCP : quelles sources de
MCP-RachiDAR le voient, et ce qui reste invisible. Légende : **VU** (mesuré
dans le laboratoire), **partiel** (une partie seulement), **invisible**,
*raisonné* (déduit sans mesure dédiée). Chaque case renvoie à sa preuve.

Sources : P = sondes passives réseau (PCAP, Zeek + paquet) ; X = journal du
proxy inverse ; A = sonde active ; O = agent de poste (osquery) ; N = nom
(SNI, DNS) contre le registre officiel.

| Situation | P | X | A | O | N | Reste invisible |
|---|---|---|---|---|---|---|
| **HTTP interne**, segment observé | **VU** : contenu, authentification, outils, attaques (corpus 48/48, vrais clients M7.1) | sans objet | **VU** : existence, authentification (`MCP_CONFIRME`, M9.1) | **VU** si poste géré (M9.3) | sans objet (nom interne) | rien de majeur ; hors du segment observé, tout (objection 3) |
| **HTTPS derrière un proxy contrôlé** | partiel : poignée de main TLS seule (M8.2) | **VU** pour 2026-07-28 : méthode, outil, version, présence d'authentification, rebinding ; trompé par la désynchronisation, aveugle à l'époque héritée (M8.2, M9.0 nginx et Envoy) | **VU** à travers le proxy (*raisonné* : même requête que M9.1) | **VU** si poste géré | partiel : SNI s'il s'agit d'un nom public du registre | corps des requêtes ; époque héritée |
| **HTTPS sans proxy, avec nom** | partiel : SNI et volumes ; aucune alerte MCP (M9.1 : TLS seul) | sans objet | **VU** : `MCP_PROTEGE` sans contournement, ou `MCP_CONFIRME` (M9.1) | **VU** si poste géré | **VU** si le nom est au registre (M9.2 ; faux positifs : noms génériques) | usage, appelants, outils, exploitation |
| **HTTPS par adresse IP** (pas de nom) | partiel : flux TLS sans nom | sans objet | **VU** si protégé (le SDK vérifie l'authentification avant le Host) ; **INDETERMINE** si non protégé et filtrant le Host, sans nom connu (mesuré, M9.1) | **VU** si poste géré | invisible | existence d'un serveur non protégé filtrant le Host ; usage |
| **Serveur local stdio** | invisible | invisible | invisible | **VU** : processus, configuration, sans lire le contenu (M9.3) | invisible | contenu des échanges ; postes non gérés |
| **Serveur HTTP local exposé** (poste qui écoute sur toutes les interfaces) | **VU** s'il est utilisé depuis le réseau (M9.5) | sans objet | **VU** joignable ; seul, `INDETERMINE` sans nom (M9.5) | **VU** : logiciel et exposition (M9.3) | sans objet | rien quand les trois sources sont réunies (fusion M9.5, corroboré) |
| **Serveur inactif** (aucun trafic) | invisible (0 %, M7.3, 7B.1) | invisible | **VU** au balayage s'il vit pendant un passage (simulation 61 % au pas T ; réel 2 fantômes sur 4 ; M9.1 balayage) | **VU** s'il tourne sur un poste géré | invisible | serveur né et mort entre deux balayages |
| **Poste non géré** (appareil personnel) qui utilise un MCP public | partiel : SNI, DNS, volumes | sans objet | interdit (serveur externe : jamais sondé) | invisible | **VU** si le nom est au registre (M9.2) | serveurs hors registre ; ECH et DNS chiffré (*raisonné*, non mesuré) |

## Lecture pour l'article

- Aucune source seule ne couvre toutes les situations ; chaque ligne est
  couverte par au moins une source, SAUF le contenu des échanges chiffrés sans
  point de terminaison contrôlé et les appareils non gérés qui parlent à un
  serveur hors registre.
- Le déploiement recommandé est HYBRIDE : passif continu (usage, attaques),
  actif périodique sur les plages déclarées (existence, serveurs inactifs),
  agent de poste (stdio), journal de proxy là où le TLS est terminé, noms contre
  le registre (MCP publics). La fusion (docs/FUSION.md) en fait un inventaire.
- Toutes les mesures sont de LABORATOIRE (trafic généré par nous, un serveur
  par cas, une démonstration par situation) : elles montrent qu'une source voit
  une situation, pas avec quelle fréquence dans un vrai réseau.
