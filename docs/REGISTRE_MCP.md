# Usage de serveurs MCP publics : SNI, DNS et registre officiel (M9.2)

`analyzer/registre_mcp.py`, règle `rules/sigma/mcp_externe_utilise.yml`,
instantané `datasets/registre-mcp/`, démonstration `scripts/demo_registre.sh`,
preuves `docs/registre_m9_2/`.

## La question

Un poste interne qui utilise un serveur MCP PUBLIC (un service en ligne) fait
sortir des données de l'organisation vers un outil d'IA tiers. Le contenu est
chiffré, mais deux métadonnées restent lisibles par une sonde passive : le nom
demandé dans la poignée de main TLS (SNI, `ssl.log` de Zeek ou
`analyzer/tls_metadata.py` pour un PCAP) et la requête DNS (`dns.log`). On les
compare aux points d'accès publiés dans le registre MCP officiel.

## Alerte `MCP_EXTERNE_UTILISE`

| Preuve | Nom d'hôte | Sévérité |
|---|---|---|
| `sni` : connexion TLS établie vers ce nom | évocateur (contient « mcp ») | MOYENNE |
| `sni` | générique (`api.exemple.com/mcp`) | BASSE |
| `dns` : nom seulement résolu | tous | BASSE |

Une seule alerte par (poste, nom) : une requête DNS suivie d'une connexion TLS
au même nom donne une alerte, avec la preuve forte. Sévérités NON validées
empiriquement (M13.7). Les services autorisés par l'organisation vont dans la
politique (`mcp_externes_autorises`, noms d'hôte ou noms du registre).

## Choix contre les faux positifs (écrits avant la mesure)

- **Correspondance exacte** du nom d'hôte ; un sous-domaine n'est pas le même
  hôte.
- **Hôtes modèles écartés** (`{tenant}.exemple.com`) : leur suffixe pourrait
  désigner tout un hébergeur. 241 sont écartés dans l'instantané, au prix de ne
  pas voir les serveurs à locataires.
- **Serveurs supprimés écartés, dépréciés gardés** : un point d'accès déprécié
  peut encore servir.

## Ce que dit l'instantané du 2026-11-09

30 404 noms d'hôte indexés, dont 8 038 seulement (26 %) contiennent « mcp » ;
22 366 sont génériques (domaine principal d'un éditeur, sous-domaine d'API
partagé). 835 noms servent plusieurs serveurs du registre. Le risque de faux
positif sur les noms génériques est donc structurel, et l'alerte le signale par
`nom_evocateur_mcp`.

## Mesures

**Faux positifs sur du trafic tiers réel antérieur à MCP** (captures CTU de
2017 : toute correspondance est forcément fausse) :

| Capture | Poignées TLS | Requêtes DNS | Noms distincts | Alertes |
|---|---|---|---|---|
| CTU-Normal-32 (2017-05-02) | 10 247 | 55 256 | 4 878 | **1** : `gtmetrix.com`, BASSE (nom générique : un éditeur publie son serveur MCP sur son domaine principal ; la simple visite du site déclenche) |
| CTU-Normal-23 (2017-04-18) | 3 076 | 12 364 | 1 210 | 0 |

**Démonstration dans le laboratoire** : des noms RÉELS du registre, choisis par
une règle fixée d'avance (ordre alphabétique : premier et deuxième noms
évocateurs, premier nom générique), sont SIMULÉS par un serveur DNS du labo
(`scripts/dns_labo.py`, qui ne relaie jamais rien) et pointent vers un
conteneur du labo. Le client (trafic GÉNÉRÉ PAR NOUS) se connecte à deux noms,
en résout un troisième sans s'y connecter, et contacte un nom hors registre.

| Observation | Zeek (SNI + DNS) | PCAP (SNI) | Avec liste blanche du nom générique |
|---|---|---|---|
| TLS vers le nom évocateur | MOYENNE | MOYENNE | MOYENNE |
| TLS vers le nom générique | BASSE | BASSE | (autorisé : rien) |
| DNS seul vers le second nom évocateur | BASSE | (pas de DNS dans tls_metadata) | BASSE |
| TLS vers le nom hors registre (témoin) | rien | rien | rien |

Contrôle de confinement : 0 trame émise par le client hors du labo, sur 43,
tous protocoles confondus. La capture contenait aussi 9 trames non IPv4
d'autres émetteurs, dont des annonces mDNS IPv6 de la MACHINE HÔTE relayées
par le pont Docker : elles n'ont rien à voir avec l'expérience, Zeek ne lit que
l'IPv4 (`-f ip`) et aucun journal publié ne les contient.

## Limites

- **Instantané daté** : un serveur publié après le 2026-11-09 n'est pas connu.
- **Noms génériques** : faux positifs structurels (mesuré : 1 sur 4 878 noms
  tiers). Un serveur MCP hébergé sur le domaine principal d'un éditeur ne peut
  pas être distingué de son site par le seul nom.
- **SNI masqué** : avec Encrypted Client Hello (ECH), le nom n'est plus lisible ;
  le DNS chiffré (DoH, DoT) cache aussi la requête. Non mesuré ici.
- **Serveurs absents du registre** : beaucoup de serveurs publics n'y sont pas.
- **Pays de destination** : non fait. Dans le laboratoire, toutes les
  destinations sont des adresses privées : une géolocalisation n'y peut pas
  être évaluée. Base libre candidate (DB-IP Lite) : licence NON VÉRIFIÉE.
- **Attribution DNS** : derrière un résolveur d'entreprise, la sonde voit le
  résolveur et non le poste, sauf si elle est placée avant lui.
