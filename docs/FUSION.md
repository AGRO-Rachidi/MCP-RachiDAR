# Fusion des vues : un serveur, ses sources (M9.5)

`analyzer/fusion.py`, événement de graphe `SERVEUR_FUSIONNE`
(`analyzer/neo4j_peupler.py`), démonstration `scripts/demo_fusion.sh`, preuves
`docs/fusion_m9_5/`.

## Règles d'identité

1. **Clé réseau (adresse, port)** pour les sondes passives, le proxy, la sonde
   active et un serveur de poste qui écoute un port.
2. **Serveur stdio d'un poste** : (adresse du poste, `stdio:<paquet>`) ; fusionné
   avec le serveur du MÊME paquet qui écoute un port sur le même poste
   (instabilité d'identité constatée en M9.3).
3. **Serveur public vu par son nom** (SNI, DNS) : clé `nom:<hôte>`, JAMAIS
   fusionnée par adresse, car un hébergeur ou un CDN sert des milliers de
   services sur la même adresse et le même port. Le premier essai de la fusion
   le faisait (deux noms publics du labo devenus un seul serveur) : erreur
   corrigée avant publication. Une clé `nom:` ne rejoint un serveur réseau que
   s'il porte déjà ce nom (Host observé, ressource RFC 9728).

## Confiance

| Source | Confiance | Pourquoi |
|---|---|---|
| Passif (PCAP, Zeek) | haute | la requête MCP elle-même est observée |
| Journal de proxy | haute | en-têtes `Mcp-*` de la révision 2026-07-28 |
| Actif `MCP_CONFIRME` | haute | preuve du client officiel |
| Actif `MCP_PROTEGE` | moyenne | 401 et métadonnées RFC 9728 : non propres à MCP |
| Actif `INDETERMINE` | faible | la cible refuse sans dire pourquoi |
| Poste (osquery) | moyenne | heuristique de ligne de commande |
| Nom (registre) | moyenne si SNI évocateur, sinon faible | un nom n'est pas un protocole |

Confiance globale = la plus haute des sources. **Corroboré** = au moins deux
familles INDÉPENDANTES (PCAP et Zeek lisent le même fil : une seule famille).
Authentification : `absente`, `exigee`, `inconnue` ou `contradictoire` quand des
sources se contredisent.

## Démonstration (2026-11-09)

Le serveur `notes-mcp` du poste simulé (0.0.0.0:8765), observé EN MÊME TEMPS par
l'agent du poste, la sonde passive (client généré par nous, 3 `tools/list` sans
authentification) et la sonde active :

| Source | Ce qu'elle apporte |
|---|---|
| Poste | quel logiciel (`notes-mcp`), écoute sur toutes les interfaces |
| Passif | il est UTILISÉ sans authentification (AUTH_ABSENTE, INVENTAIRE_OUTILS_EXPOSE) |
| Actif | il est joignable du réseau ; `INDETERMINE` seul (421, aucun nom connu) |
| **Fusion** | **un serveur, 3 sources, confiance haute, corroboré, exposé, sans authentification** (relu dans Neo4j) |

Aucune source seule ne donnait ce tableau : l'actif seul n'aurait rien confirmé,
le passif seul n'aurait pas su quel logiciel, le poste seul n'aurait pas su
qu'il était utilisé depuis le réseau.

Sur les preuves des lots M9.1 à M9.3 réunies (expériences distinctes) : 8
serveurs, dont 1 corroboré (6400 : passif et actif).

## Limites

- Une seule démonstration à trois sources, dans le laboratoire.
- Pas de dimension temporelle : une observation ancienne compte autant qu'une
  récente (champ `derniere_vue` conservé, non exploité).
- Derrière un NAT ou un proxy, la clé (adresse, port) ne désigne plus le
  serveur : la fusion peut alors réunir à tort, ou séparer à tort.
