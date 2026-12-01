# Fuzzing des parseurs (M10.4) et déni de service par trafic malformé (M10.6)

## Pourquoi

Tout ce que lisent les parseurs de MCP-SENTINEL vient d'un tiers potentiellement
hostile : paquets réseau, journaux Zeek ou proxy, résultats osquery d'un poste,
réponses d'un serveur sondé. Contrat vérifié : **quelle que soit l'entrée, le
parseur rend la main** (il peut ignorer, renvoyer rien) ; il ne lève jamais
d'exception. Un plantage est un déni de service : un seul paquet piégé arrête
l'analyse de tout le reste, y compris de l'attaque qui le suit.

## Méthode

- Outil : Hypothesis 6.170.14 (tests par propriétés), intégré à pytest.
- 18 cibles (tests/test_fuzz_parseurs.py) : couche commune (JSON-RPC, HTTP,
  réassemblage TCP, découpage HTTP, SNI, en-têtes encodés) ; lecteur PCAP maison et
  ClientHello (tls_metadata) ; Zeek (JSON, TSV, règles) ; proxy ; osquery (journal,
  événements, lignes de commande) ; sonde active (réponse JSON ou SSE, preuves de
  version, défi Bearer, garde contre la SSRF).
- Entrées : pur hasard ET « presque valide » (JSON-RPC aux valeurs de type
  quelconque, requêtes HTTP aux en-têtes MCP) ; plus des textes hostiles connus
  (imbrication profonde, entier géant, substituts UTF-16, octet nul, BOM).
- Deux profils : `ci` (150 cas par cible, à chaque poussée) et `campagne` (mesure
  publiée ci-dessous, `scripts/campagne_fuzz.sh`).
- Chaque défaut est corrigé ET figé par un test déterministe
  (tests/test_fuzz_regressions.py, 14 tests) qui ÉCHOUE sur le code d'avant (13 sur
  14 ; le quatorzième vérifie au contraire qu'un comportement n'a pas changé).

## Défauts trouvés (F1 à F9 : profil ci ; F10 : campagne à 10 000 cas)

Classés par QUI peut les déclencher, ce qui fixe leur gravité.

| N° | Composant | Entrée | Effet avant correction | Qui peut le déclencher |
|---|---|---|---|---|
| F1 | sonde PCAP (`extraire_json_rpc`) | corps JSON imbriqué au-delà d'environ 1 000 niveaux | `RecursionError` : **arrêt de l'analyse de toute la capture** | n'importe qui sur le réseau observé |
| F2 | sonde PCAP | « id » JSON-RPC de plus de 4 300 chiffres | `ValueError` : même arrêt | n'importe qui sur le réseau |
| F3 | sonde active | `serverInfo` qui n'est pas un objet ; réponse imbriquée | `AttributeError`, `RecursionError` : arrêt de la sonde | un serveur sondé hostile |
| F4 | sonde active | `error.data` qui n'est pas un objet | `AttributeError` | un serveur sondé hostile |
| F5 | lecteur Zeek | ligne tronquée (rotation pendant l'écriture) ou qui n'est pas un objet | `JSONDecodeError` : journal entier rejeté | incident courant ; journal altéré |
| F6 | règles Zeek | champ attendu texte reçu en liste ou objet ; horodatage hors limites | `AttributeError`, `OverflowError` | journal altéré (Zeek ne le produit pas : schéma typé) |
| F7 | lecteur proxy | ligne JSON qui n'est pas un objet ; ligne imbriquée | `AttributeError`, `RecursionError` | journal altéré |
| F8 | lecteur osquery | ligne illisible ou non-objet dans le journal d'osqueryd | `JSONDecodeError` | journal altéré ; incident courant |
| F9 | événements osquery | colonne absente (`pid`, `address`, `path`), valeur nulle ou d'un autre type | `KeyError`, `TypeError` | poste compromis ; autre version d'osquery |
| F10 | sonde PCAP (règle de désynchronisation) | `"method": {}` (méthode qui n'est pas un texte) | `TypeError` : arrêt de l'analyse de la capture | n'importe qui sur le réseau |

Corrections : un lecteur JSON qui ne lève jamais (`mcp_common.charger_json`) ;
entiers géants gardés en texte (le message reste lisible) ; lignes illisibles
ignorées **et comptées** sur la sortie d'erreur (jamais de perte silencieuse) ;
valeurs d'un type inattendu écartées avant usage.

## Évasion découverte en corrigeant F1 et F2

Ignorer proprement un corps illisible ne suffit pas : un attaquant pourrait alors
CACHER une requête MCP derrière une imbrication profonde ou un « id » géant. Vérifié
dans le labo (2026-11-14), corps envoyés directement aux cibles :

| Corps | SDK Python mcp 2.3.0 (cible mcp-2026) | SDK TypeScript 1.23.0 (cible dnsrebind-vuln) |
|---|---|---|
| tools/list, « id » de 5 000 chiffres | refusé à la lecture (-32700) | refusé (400, schéma) |
| tools/list, « params » imbriqué 20 000 fois | refusé à la lecture (-32700) | **EXÉCUTÉ** : inventaire des outils renvoyé |
| tools/call echo, « _meta » imbriqué 20 000 fois | non essayé (refus de lecture déjà constaté) | **EXÉCUTÉ** : réponse de l'outil renvoyée |

Correction : pour l'imbrication trop profonde SEULEMENT, lecture de secours au
niveau du texte (marque JSON-RPC 2.0 et première « method »), comme le fait déjà le
paquet Zeek ; l'événement porte `lecture_partielle`. Un corps simplement tronqué
garde son comportement d'avant (corpus inchangé).

## Déni de service et évasion par le trafic : scores A et B (M10.6)

Capture GÉNÉRÉE PAR NOUS (`scripts/generer_pcap_dos.py`, six connexions TCP
complètes) : deux corps de déni de service pur, trois requêtes MCP piégées (dont
deux réellement exécutées par le serveur TypeScript), puis une requête MCP légitime.
Score A : code du commit 04193a7 ; score B : code corrigé.

| Sonde | A | B |
|---|---|---|
| PCAP (`mcp_fingerprint.py`) | **plantage** (`RecursionError`) ; 0 requête MCP sur 4 détectée | analyse terminée ; 4 sur 4 (AUTH_ABSENTE, et INVENTAIRE pour les trois tools/list) |
| Zeek 9.0.0 + paquet, puis `zeek_parser.py` | 4 sur 4 | 4 sur 4 |

Le paquet Zeek était déjà robuste (il lit le texte, sans décoder tout le JSON) ; le
défaut était propre à la sonde PCAP.

## Campagne publiée

Première campagne (2026-11-14, 10 000 cas par cible) INTERROMPUE à la demande de
l'auteur après 9 cibles sur 18 en 38 minutes : non publiée. Elle a trouvé F10, à
10 000 cas, que les 150 cas du profil ci n'atteignaient pas. Campagne complète :
à mesurer (durée et nombre de cas par cible, statistiques d'Hypothesis), puis
publiée ici telle quelle.

## Limites

- Fuzzing par propriétés, NON guidé par la couverture du code : il peut manquer un
  chemin rare qu'un fuzzer guidé (atheris) atteindrait. Travail futur.
- Scapy (décodage des paquets) et Zeek eux-mêmes ne sont PAS fuzzés : hors du code
  de MCP-SENTINEL. Seule leur sortie l'est (charges TCP, lignes de journal).
- En lecture de secours, le NOM de l'outil n'est pas identifié (seule la méthode) :
  un attaquant pourrait placer un faux « name » dans la partie imbriquée ; la règle
  OUTIL_NON_AUTORISE ne s'applique donc pas à ces requêtes.
- Évasion vérifiée sur deux SDK seulement ; les autres serveurs ne sont pas essayés.
- Une imbrication profonde dans une requête MCP est en soi anormale ; elle n'est pas
  encore signalée comme telle (piste : constat dédié).
