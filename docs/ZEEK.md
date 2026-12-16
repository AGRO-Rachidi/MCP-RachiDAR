# MCP-RachiDAR et Zeek

Zeek est souvent déjà déployé dans un SOC et produit des journaux structurés en
continu. `analyzer/zeek_parser.py` lit un `http.log` Zeek (JSON ou TSV) et
produit les mêmes alertes JSON Lines que l'analyseur PCAP, en réutilisant les
règles de `analyzer/mcp_common.py`.

Le projet fournit un paquet Zeek, `zeek-mcp-rachidar/` (format zkg), qui
ajoute à `http.log` les sept champs dont la détection MCP a besoin (voir
`zeek-mcp-rachidar/README.md`). Sans lui, un Zeek standard ne voit qu'une
partie des classes.

## Environnement de mesure

- Zeek 9.0.0 (version LTS), image officielle `zeek/zeek:9.0.0`, empreinte
  `sha256:70733f4e540ba1608e37e00c6a93d009f79734262c9ec2ba09d90aa9abc16de5`,
  536 Mo sur disque (environ 176 Mo compressés au téléchargement).
- Conteneur jetable (`--rm`), option `-C`, sortie JSON, utilisateur non root.
- Entrée : la capture RÉELLE `tests/fixtures/demo-mcp.pcap` (16 flux TCP,
  voir `tests/fixtures/README.md`). Commande : `bash scripts/generer_logs_zeek.sh`.

## Tableau de correspondance sur la même capture réelle (2026-10-24)

Comptages produits par les sondes elles-mêmes, pas déduits.

| Classe / événement | Analyseur PCAP | Zeek standard | Zeek + paquet | Explication des différences |
|--------------------|----------------|---------------|---------------|-----------------------------|
| Serveurs MCP vus | 2 | 2 | 2 | l'URI `/mcp` suffit, elle est dans http.log |
| AUTH_ABSENTE | 8 | 0 (indéterminé) | 8 | Zeek standard ne journalise pas l'en-tête Authorization ; le paquet journalise sa présence (`auth_present`) |
| INVENTAIRE_OUTILS_EXPOSE | 2 | 0 | 2 | exige la méthode `tools/list`, qui est dans le corps ; le paquet la lit (`mcp_method_body`) |
| REBINDING_DNS | 4 | 4 | 4 | le champ `host` est dans http.log standard |
| FREQUENCE_ANORMALE | 2 | 0 | 0 | règle implémentée seulement dans l'analyseur PCAP (fenêtre glissante) ; portage possible, non fait |
| Conformité flux par flux | 16/16 | 8/16 | 16/16 | les 8 écarts du Zeek standard sont exactement les flux `exposition_sans_auth` |
| Version du protocole | oui (corps et en-tête) | non | oui (depuis M4.6) | le paquet lit l'en-tête `MCP-Protocol-Version`, le `protocolVersion` d'un `initialize` (`mcp_protocol_version_body`) et, depuis M5.1, la version du `_meta` moderne (`mcp_meta_version_body`), ce qui permet de détecter un conflit de version en-tête/corps |
| Agent (clientInfo) | oui | non | non | clientInfo est dans le corps ; le paquet ne l'extrait pas (minimisation) |
| Outil appelé | oui (corps) | non | oui (depuis M4.0) | corps via `mcp_tool_name_body` (option `log_tool_name`), ou en-tête `Mcp-Name` (2026-07-28) |
| Outils exposés (réponse tools/list) | oui | non | non | contenu des réponses non journalisé |

Le test `tests/test_zeek_parser.py::test_coherence_avec_pcap_meme_capture`
vérifie que, flux par flux, l'analyseur PCAP et le parser Zeek enrichi lèvent
exactement les mêmes alertes de requête sur cette capture.

Conclusion : avec le paquet, Zeek couvre toutes les classes de requête au
même niveau que l'analyseur PCAP, sans conserver ni corps ni secret. Il reste
en deçà pour le graphe agents/outils (clientInfo, outils exposés), qui exige
le contenu des messages.

## Nom de l'outil appelé (ajout M4.0, option `log_tool_name`)

Depuis M4.0, le paquet journalise aussi `mcp_tool_name_body` : le nom de
l'outil d'un `tools/call`, lu dans `params.name`. Option redéfinissable
`MCPRachiDAR::log_tool_name`, activée par défaut.

Pourquoi c'est acceptable et nécessaire :
- un nom d'outil (`read_query`, `lire_capteur`) n'est ni une donnée
  personnelle ni un secret : il décrit une fonction du serveur ;
- il est indispensable à `OUTIL_NON_AUTORISE` sur l'époque héritée, qui n'a
  pas d'en-tête `Mcp-Name` ; pour l'époque 2026-07-28, l'en-tête suffit déjà ;
- il rend visible la désynchronisation portant sur `Mcp-Name`.

Ce qui reste exclu : les ARGUMENTS de l'outil (vérifié par test : les
valeurs `T1` et `L2` des captures n'apparaissent pas dans les journaux).

Prudence d'extraction : le nom n'est lu que s'il est la première clé de
`params` (forme produite par les SDK). Ailleurs, une clé `name` peut
appartenir à `clientInfo` ; mieux vaut ne rien journaliser qu'un faux nom.

Effet mesuré (Zeek 9.0.0, captures réelles, sans politique) :

| Capture | Avant M4.0 | Après M4.0 |
|---------|------------|------------|
| révision 2026-07-28 (18 flux) | 16/18 (M05 invisible) | 18/18 |
| mcp-pinot, époque héritée (6 flux) | 6/6 | 6/6 (outil désormais attribué) |

Depuis M4.6, le paquet lit aussi `protocolVersion` dans le corps d'un
`initialize` (`mcp_protocol_version_body`) : la version de l'époque héritée,
autrefois invisible pour Zeek, est désormais détectée. Sur le corpus v1.1,
Zeek atteint 48/48 flux conformes avec ET sans politique, comme la sonde PCAP.

## Ce que le paquet ne fait pas, volontairement

- Il ne journalise jamais la valeur d'un en-tête d'authentification.
- Il ne journalise jamais le corps ni les arguments d'un outil. Seuls le nom
  de la méthode JSON-RPC, pour `tools/call` le nom de l'outil, et pour
  `initialize` la version du protocole (une date, pas un secret) sont extraits
  des 4 premiers Ko du corps.
- Il ne lit pas les réponses (liste d'outils exposés) : ce serait journaliser
  des données métier, hors du strict nécessaire à la détection.

## Limites connues

- Option `-C` : à réserver aux captures faites sur la machine émettrice (docs/BANC_EVASION.md, essais du
  2026-12-15).

- Trafic chiffré (HTTPS) : Zeek ne voit ni en-têtes ni corps sans
  déchiffrement ; seules les métadonnées TLS restent (voir
  `analyzer/tls_metadata.py`).
- Extraction textuelle de `"method"` : un objet imbriqué contenant une clé
  `method` placé avant la méthode principale tromperait l'extraction (les SDK
  officiels placent `method` avant `params`).
- Validé sur une seule capture de laboratoire (16 transactions HTTP) ; pas
  encore sur trafic tiers.

## L'option `-C` : pour les essais, pas par habitude

`-C` dit à Zeek d'ignorer les sommes de contrôle des paquets. Nos captures de laboratoire en ont besoin :
la carte les calcule après la capture, elles y paraissent donc fausses. En production, un attaquant peut
profiter de `-C` : un paquet à somme fausse est rejeté par le vrai serveur, mais cru par Zeek. Essayez
d'abord SANS `-C`. Si Zeek se plaint de sommes invalides, désactivez le calcul différé de la carte de
capture (`ethtool -K <carte> rx off tx off`, droits d'administration) plutôt que de garder `-C`.
