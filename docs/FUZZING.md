# Fuzzing des parseurs (M10.4) et déni de service par trafic malformé (M10.6)

## Pourquoi

Tout ce que lisent les parseurs de MCP-RachiDAR vient d'un tiers potentiellement
hostile : paquets réseau, journaux Zeek ou proxy, résultats osquery d'un poste,
réponses d'un serveur sondé. Contrat vérifié : **quelle que soit l'entrée, le
parseur rend la main** (il peut ignorer, renvoyer rien) ; il ne lève jamais
d'exception. Un plantage est un déni de service : un seul paquet piégé arrête
l'analyse de tout le reste, y compris de l'attaque qui le suit.

## Méthode

- Outil : Hypothesis 6.170.14 (tests par propriétés), intégré à pytest.
- 26 cibles (18 en M10.4 ; 3 le 2026-12-11 : PCAP de bout en bout, HTTP assemblé, constats sur
  journaux altérés ; 5 le 2026-12-16 : lectures TCP contradictoires, jeux de caractères, noms
  trompeurs, décisions, vérificateur de politique) (tests/test_fuzz_parseurs.py) : couche commune (JSON-RPC, HTTP,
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
  (tests/test_fuzz_regressions.py) qui ÉCHOUE sur le code d'avant. En M10.4 : 15 sur
  16, le seizième vérifiant au contraire qu'un comportement n'a pas changé.

## Défauts trouvés (F1 à F9 : profil ci ; F10 à F12 : campagnes de M10.4 ; F13 à F15 : 2026-12-11)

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
| F11 | règles Zeek (rebinding) | champ `host` ou adresse reçus comme booléens | `AttributeError` | journal altéré (Zeek ne le produit pas : schéma typé) |
| F12 | lecteur Zeek TSV | ligne `#separator` sans valeur | `IndexError` : journal entier rejeté | journal tronqué ou altéré |
| F13 | constats | `"severite": null` dans un journal d'événements | `KeyError` : tableau de bord muet | journal altéré |
| F14 | constats | `"code_http": 1e999`, lu comme un infini | `OverflowError` : tableau de bord muet | journal altéré |
| F15 | fonction commune `identifiant_agent` | `"clientInfo": true` | `AttributeError` | personne sur le code livré : la sonde normalise le message avant l'appel (vérifié de bout en bout, 0 message perdu) |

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

Machine : 4 cœurs, 7,2 Go de mémoire, Python 3.12.4, Hypothesis 6.170.14. Profil
« campagne », 10 000 cas au plus par cible (`scripts/campagne_fuzz.sh 10000`).
Journaux bruts : `mesures/m10/fuzz/` (non versionnés).

1. **Première campagne, 2026-11-14 : INTERROMPUE** à la demande de l'auteur après 9
   cibles sur 18 en 38 minutes ; non publiée en chiffres. Elle a trouvé F10, que les
   150 cas du profil ci n'atteignaient pas.
2. **Campagne complète, 2026-12-09, d'un seul tenant** : 12 h 15 à 13 h 25 UTC,
   **4 215 s** (1 h 10 min). Pendant 7 minutes (12 h 24 à 12 h 31 UTC), une
   reproduction de la CI tournait en parallèle, limitée à un cœur : la durée est
   donc légèrement majorée.
   - 16 cibles : **10 000 cas chacune sans défaut** (160 000 cas ; cas « invalides »,
     rejetés par les générateurs, non comptés : de 0 à 881 selon la cible).
   - 2 cibles (règles Zeek, lecteur TSV) : arrêt au PREMIER cas, un exemple fautif
     gardé dans la base locale d'Hypothesis depuis la campagne interrompue ayant été
     rejoué d'abord : aucun cas neuf essayé. Défauts F11 et F12, corrigés.
3. **Seconde passe, 2026-12-09, sur ces 2 cibles après correction** : 10 000 cas
   chacune, **0 défaut**, 139 s.

**Total de M10.4 : 180 000 cas sans défaut sur le code de v0.10-article, 18 cibles sur
18 ; 12 défauts trouvés et corrigés (F1 à F12).**

| Cible | Cas (campagne complète) | Durée de génération (s) |
|---|---|---|
| JSON-RPC (`extraire_json_rpc`) | 10 000 | 105 |
| HTTP puis règles | 10 000 | 71 |
| en-têtes encodés | 10 000 | 7 |
| réassemblage TCP puis découpage | 10 000 | 18 |
| découpage HTTP | 10 000 | 68 |
| SNI | 10 000 | 6 |
| ClientHello | 10 000 | 6 |
| lecteur PCAP maison | 10 000 | 542 |
| Zeek : lecture et analyse | 10 000 | 739 |
| Zeek : règles (F11) | 0, puis 10 000 en seconde passe | 0, puis 125 |
| Zeek : TSV (F12) | 0, puis 10 000 en seconde passe | 0, puis 5 |
| proxy | 10 000 | 958 |
| osquery : journal | 10 000 | 1 144 |
| osquery : événements | 10 000 | 261 |
| osquery : lignes de commande | 10 000 | 5 |
| sonde active : réponse | 10 000 | 97 |
| sonde active : preuves | 10 000 | 145 |
| sonde active : défi et URL | 10 000 | 9 |

Leçon de méthode : la base locale d'Hypothesis rejoue d'abord les échecs connus. Une
campagne publiée doit le dire, et le nombre de cas réellement essayés doit être lu
dans les statistiques, pas supposé.

### Campagne du 2026-12-11, après l'audit (21 cibles)

Code 23a946f, même machine, même profil, d'un seul tenant : 1 h 35 à 4 h 03 UTC,
**8 894 s** (2 h 28 min). Machine partagée avec la rédaction de l'article, sans autre mesure en parallèle.

- 20 cibles : **10 000 cas chacune sans défaut** (200 000 cas).
- 1 cible (HTTP puis règles) : défaut F15 après 1 954 cas, corrigé.
- Seconde passe sur cette cible après correction : 10 000 cas, **0 défaut**, 64 s.

**Total : 210 000 cas sans défaut, 21 cibles sur 21.** Les 20 autres cibles n'ont pas
été rejouées après la correction de F15, qui n'ajoute qu'un contrôle de type. Cibles
les plus longues : PCAP de bout en bout (2 289 s), journal osquery (1 823 s), proxy
(1 465 s). F13 et F14 ont été trouvés avant cette campagne, par la nouvelle cible
« constats sur journaux altérés ».

F15 aurait échappé à M10.4, où la même cible avait passé 10 000 cas : un tirage au
hasard ne prouve pas l'absence de défaut.

### Cinq cibles de plus (2026-12-16)

Passe CIBLÉE de 5 000 cas sur chacune des cinq nouvelles cibles, pas une campagne complète : les 21
autres n'ont pas été rejouées sur le code de la mission 11, au-delà du profil `ci`. Deux défauts
trouvés et corrigés : un fichier de décisions abîmé arrêtait la construction des constats ; une
valeur non liste dans la politique arrêtait son vérificateur. Les deux supposent d'altérer un
fichier local. Après correction : 25 000 cas sans défaut. Une campagne complète restait à faire
avant toute version citée dans l'article : elle est faite, voir ci-dessous.

### Campagne complète du 2026-12-19 (26 cibles)

Code de détection de f61781d (l'arbre de travail ne différait que par la documentation, l'article,
les Dockerfile du labo et le nom de l'auteur dans `dashboard/config.py`). Même machine (4 cœurs,
7,2 Go), Python 3.12.4, Hypothesis 6.170.14, profil `campagne`, 10 000 cas par cible, d'un seul
tenant : 14 h 45 à 16 h 28 UTC, **6 124 s** (1 h 42 min). Journal brut :
`mesures/m10/fuzz/campagne_20261219T144533Z.txt`.

Machine PARTAGÉE pendant la campagne (à dire avec la durée) : une passe de la suite de tests
ordinaire (618 tests, 81 s), gitleaks sur l'historique, la reproduction des trois CVE dans le labo
(conteneurs démarrés puis arrêtés) et la réécriture de l'article. Les durées ci-dessous sont donc
des majorants grossiers, pas des mesures de performance.

**Résultat : 26 cibles sur 26, 10 000 cas chacune, 260 000 cas sans aucun défaut.** Cas écartés
par les filtres d'Hypothesis (« invalid ») non comptés dans ces 260 000. Cibles les plus longues :
PCAP de bout en bout (1 412 s), journal osquery (1 061 s), proxy (868 s), Zeek (709 s).

Comme en décembre pour F15 : une campagne sans défaut ne prouve pas l'absence de défaut, elle dit
seulement que 10 000 tirages au hasard par cible n'en ont pas trouvé.

## Limites

- Fuzzing par propriétés, NON guidé par la couverture du code : il peut manquer un
  chemin rare qu'un fuzzer guidé (atheris) atteindrait. Travail futur.
- Scapy (décodage des paquets) et Zeek eux-mêmes ne sont PAS fuzzés : hors du code
  de MCP-RachiDAR. Seule leur sortie l'est (charges TCP, lignes de journal).
- En lecture de secours, le NOM de l'outil n'est pas identifié (seule la méthode) :
  un attaquant pourrait placer un faux « name » dans la partie imbriquée ; la règle
  OUTIL_NON_AUTORISE ne s'applique donc pas à ces requêtes.
- Évasion vérifiée sur deux SDK seulement ; les autres serveurs ne sont pas essayés.
- Une imbrication profonde dans une requête MCP est en soi anormale ; elle n'est pas
  encore signalée comme telle (piste : constat dédié).
