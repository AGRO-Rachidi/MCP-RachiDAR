# Faux positifs de conception (M4.2)

Deux règles levaient des alertes sur du trafic légitime, par construction.
Elles ont été révélées par les captures réelles (tests/fixtures/README.md).
Ce document décrit les corrections et la méthode, pour qu'un relecteur
puisse les rejouer et les contester.

## 1. REBINDING_DNS : nom interne légitime contre nom inconnu

Problème : la règle ne tenait pour légitimes que `localhost`, `127.0.0.1`
et l'IP du serveur. Un nom DNS interne (nom de conteneur dans le labo,
`mcp.usine.local` en entreprise) levait l'alerte (scénario L08).

Corrections :

- **Motif** dans chaque alerte : `host_ip_differente` (le Host est une
  adresse IP autre que celle du serveur : aucun nom DNS en jeu, signal fort)
  ou `nom_non_declare` (nom absent de la liste légitime : motif du
  rebinding, mais aussi d'un nom interne non déclaré). L'analyste sait ainsi
  quelle hypothèse vérifier.
- **Domaines internes** déclarés dans la politique (`domaines_internes`,
  suffixes) : aucune liste en dur dans le code. Un suffixe valide le nom
  exact ou ses sous-domaines, jamais un nom qui le contient seulement
  (`usine.local.attacker.example` reste suspect, testé).
- **Noms courts** (`noms_courts_internes`, faux par défaut) : un rebinding
  DNS exige que le navigateur de la victime résolve un domaine PUBLIC
  contrôlé par l'attaquant ; un nom sans point ne se résout que par les
  domaines de recherche locaux. Une adresse IP n'est jamais traitée comme un
  nom court. Option désactivée par défaut, par prudence.
- Noms déclarés par serveur (`noms_dns`, depuis M3.4) : toujours valables.

Effet mesuré sur la capture réelle de démonstration (16 flux) :

| Configuration | REBINDING_DNS levés | Dont légitimes (L08) |
|---------------|---------------------|----------------------|
| sans politique | 4 | 2 |
| politique d'exemple (serveur 6300 déclaré avec son nom) | 3 | 1 (témoin 6301 non déclaré) |
| `noms_courts_internes: true` | 2 | 0 |

Les 2 alertes restantes sont les vraies tentatives (`evil.attacker.example`),
l'une acceptée (cible vulnérable), l'autre rejetée (témoin) : voir
docs/SEVERITE.md.

## 2. FREQUENCE_ANORMALE : seuil calibré et configurable

Problème : seuil arbitraire de 8 appels en 10 s par SERVEUR ; une séquence
ordinaire d'agent (initialize, tools/list, tools/call...) le dépassait.

Corrections :

- comptage par couple (client, serveur) et non plus par serveur : dix agents
  qui parlent au même serveur ne font pas une rafale ;
- règle commune aux deux sondes (`mcp_common.alertes_frequence`) : la
  sonde Zeek, qui ne l'avait pas, l'applique désormais ;
- seuil défini dans la politique (`frequence.fenetre_secondes`,
  `frequence.seuil_appels`), avec des valeurs par défaut calibrées.

Méthode de calibration (`python3 scripts/calibrer_frequence.py`) :

1. pour chaque séquence réelle (client, serveur) du corpus v1, nombre
   maximal de requêtes MCP dans une fenêtre glissante de W secondes ;
2. percentile P de ces maxima (P = 100 : le pire cas observé, l'échantillon
   étant petit) ;
3. seuil = plafond(percentile x marge), marge = 2.

Sortie réelle (2026-10-27) :

Séquences (client, serveur) mesurées : 5
| Fenêtre (s) | Maxima observés | Percentile | Seuil recommandé |
|-------------|-----------------|------------|------------------|
| 1 | [3, 3, 3, 3, 3] | P100 = 3 | 6 (marge x2) |
| 10 | [6, 8, 8, 9, 9] | P100 = 9 | 18 (marge x2) |
| 60 | [6, 8, 8, 9, 9] | P100 = 9 | 18 (marge x2) |

Valeurs retenues par défaut : fenêtre 10 s, seuil 18.

**Calibration de laboratoire, à remplacer par une baseline sur trafic
consenti** (docs/PROTOCOLE_TRAFIC_CONSENTI.md). Faiblesses à dire dans
l'article : 5 séquences seulement ; séquences écrites par nous et courtes
(8 à 9 requêtes), si bien que la fenêtre de 10 s contient la séquence
entière ; un agent réel en boucle de raisonnement peut être plus rapide ou
plus long. Le seuil sert à éviter un faux positif connu, pas à prétendre
détecter un abus avec une précision mesurée.

Effet mesuré sur le corpus v1 (sonde PCAP) : 4 FREQUENCE_ANORMALE avant
(toutes sur séquences légitimes), 0 après.
