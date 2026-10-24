# MCP-SENTINEL et Zeek

Zeek est souvent déjà déployé dans un SOC et produit des journaux structurés en
continu. `analyzer/zeek_parser.py` lit un `http.log` Zeek (JSON ou TSV) et
produit les mêmes alertes JSON Lines que l'analyseur PCAP, en réutilisant les
règles de `analyzer/mcp_common.py`.

Le projet fournit un paquet Zeek, `zeek-mcp-sentinel/` (format zkg), qui
ajoute à `http.log` les cinq champs dont la détection MCP a besoin (voir
`zeek-mcp-sentinel/README.md`). Sans lui, un Zeek standard ne voit qu'une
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
| Version du protocole | oui (corps et en-tête) | non | partielle | le paquet lit l'en-tête `MCP-Protocol-Version` ; sur l'époque héritée, la version d'`initialize` n'est que dans le corps |
| Agent (clientInfo) | oui | non | non | clientInfo est dans le corps ; le paquet ne l'extrait pas (minimisation) |
| Outil appelé | oui (corps) | non | époque moderne seulement | via l'en-tête `Mcp-Name` (révision 2026-07-28) ; absent de l'époque héritée |
| Outils exposés (réponse tools/list) | oui | non | non | contenu des réponses non journalisé |

Le test `tests/test_zeek_parser.py::test_coherence_avec_pcap_meme_capture`
vérifie que, flux par flux, l'analyseur PCAP et le parser Zeek enrichi lèvent
exactement les mêmes alertes de requête sur cette capture.

Conclusion : avec le paquet, Zeek couvre toutes les classes de requête au
même niveau que l'analyseur PCAP, sans conserver ni corps ni secret. Il reste
en deçà pour le graphe agents/outils (clientInfo, outils exposés), qui exige
le contenu des messages.

## Ce que le paquet ne fait pas, volontairement

- Il ne journalise jamais la valeur d'un en-tête d'authentification.
- Il ne journalise jamais le corps ni les arguments d'un outil. Seul le nom
  de la méthode JSON-RPC est extrait des 4 premiers Ko du corps.
- Il ne lit pas les réponses (liste d'outils exposés) : ce serait journaliser
  des données métier, hors du strict nécessaire à la détection.

## Limites connues

- Trafic chiffré (HTTPS) : Zeek ne voit ni en-têtes ni corps sans
  déchiffrement ; seules les métadonnées TLS restent (voir
  `analyzer/tls_metadata.py`).
- Extraction textuelle de `"method"` : un objet imbriqué contenant une clé
  `method` placé avant la méthode principale tromperait l'extraction (les SDK
  officiels placent `method` avant `params`).
- Validé sur une seule capture de laboratoire (16 transactions HTTP) ; pas
  encore sur trafic tiers.
