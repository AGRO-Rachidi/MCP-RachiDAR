# Démonstration en continu (M6.5)

Preuve que MCP-SENTINEL fonctionne EN DIRECT (pas sur un PCAP figé) et sans
intervention, sur 30 minutes. Reproductible :
`bash scripts/demo_continue.sh [duree_secondes]` (défaut 1800 = 30 min).

Chaîne, pendant la fenêtre :
- Zeek écoute EN DIRECT l'interface du réseau mcp-sentinel-net (paquet
  zeek-mcp-sentinel) ;
- un générateur alterne trafic NORMAL, ATTAQUES (rebinding, désynchronisation,
  inventaire sans auth) et un serveur ÉPHÉMÈRE (mcp-2026-nonconforme) qui
  apparaît puis disparaît ;
- une boucle lit les journaux Zeek toutes les 5 s, en tire les alertes
  (zeek_parser) et peuple Neo4j (neo4j_peupler) ;
- le dashboard Flask reflète l'inventaire et les alertes en direct.

## Résultats mesurés (run de 30 minutes)

- Alertes levées en direct : VERSION_PROTOCOLE_OBSOLETE 982, AUTH_ABSENTE 284,
  DESYNC_EN_TETE_CORPS 284, REBINDING_DNS 187, SERVEUR_NON_DECLARE 51,
  HOTES_MULTIPLES 42.
- État final du dashboard (depuis Neo4j) : 8 serveurs MCP, 10 alertes critiques,
  4 hautes, 7 serveurs non authentifiés, 8 non inventoriés. Le serveur éphémère
  apparaît puis disparaît de l'inventaire.
- Latence requête -> alerte (12 échantillons, `latences.csv`) : médiane ~50 s,
  min 10,6 s, max 92,3 s. Elle CROÎT au fil de la fenêtre : la boucle de démo
  ré-analyse à chaque cycle TOUT le journal Zeek cumulatif, qui grossit (plus la
  période de 5 s et le tampon de journalisation de Zeek en direct). Un
  déploiement lirait le journal en incrémental (tail) et garderait une latence
  basse constante ; c'est une limite de la BOUCLE DE DÉMO, pas de la détection.

## Artefacts (preuve)

- `etat-live-stats.json`, `etat-live-inventaire.json`, `etat-live-alertes.json`,
  `etat-live-graphe.json`, `etat-live-alertes.csv` : l'état LIVE réellement
  servi par les API du dashboard après les 30 min (données issues de Neo4j).
  C'est la preuve de contenu la plus parlante.
- `health-NN.json` : /api/health à deux instants de la fenêtre.
- `dashboard-gabarit.html` : la page du dashboard (gabarit ; il charge les
  données via ses API JS, d'où un HTML identique dans le temps). Faute de
  navigateur sans tête sur la machine du labo, la preuve d'ÉTAT est dans les
  JSON/CSV ci-dessus, pas dans une image ; le contenu y est pleinement visible.
- `latences.csv` : horodatage d'envoi, de détection, latence (s).
