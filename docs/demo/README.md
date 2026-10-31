# Démonstration en continu (M6.5)

Preuve que MCP-SENTINEL fonctionne EN DIRECT (pas sur un PCAP figé) et sans
intervention. Reproductible : `bash scripts/demo_continue.sh [duree_secondes]`
(défaut 1800 s = 30 min).

Chaîne mise en oeuvre pendant la fenêtre :
- Zeek écoute EN DIRECT l'interface du réseau mcp-sentinel-net (paquet
  zeek-mcp-sentinel) ;
- un générateur alterne trafic NORMAL, ATTAQUES (rebinding, désynchronisation,
  inventaire sans auth) et un serveur ÉPHÉMÈRE (mcp-2026-nonconforme) qui
  apparaît puis disparaît ;
- une boucle lit les journaux Zeek toutes les 5 s, en tire les alertes
  (zeek_parser) et peuple Neo4j (neo4j_peupler) ;
- le dashboard Flask reflète l'inventaire et les alertes en direct.

## Artefacts de ce dossier

- `dashboard-NN.html` : instantanés du dashboard (rendu HTML servi par Flask)
  pris toutes les 60 s pendant la fenêtre ; `dashboard-final.html` à la fin.
- `health-NN.json` : réponses de l'API /api/health aux mêmes instants.
- `latences.csv` : pour chaque attaque sondée, l'horodatage d'envoi, celui de
  l'apparition de l'alerte, et la latence (s).

Note sur les « captures d'écran » : ce sont les rendus HTML réels du dashboard
en direct (pas des images), la machine du labo n'ayant pas de navigateur sans
tête installé. Le contenu (serveurs MCP, vulnérabilités, alertes) y est
pleinement visible et horodaté ; c'est l'état exact qu'affiche le dashboard.
