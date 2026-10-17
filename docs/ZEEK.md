# MCP-SENTINEL et Zeek

Zeek est souvent déjà déployé dans un SOC et produit des journaux structurés en
continu. `analyzer/zeek_parser.py` lit un `http.log` Zeek (JSON ou TSV) et
produit les mêmes alertes JSON Lines que l'analyseur PCAP, en réutilisant les
règles de `analyzer/mcp_common.py`.

## Tableau de correspondance PCAP vs Zeek (http.log)

| Classe / événement | Analyseur PCAP | Zeek http.log seul | Pourquoi |
|--------------------|----------------|--------------------|----------|
| Présence serveur MCP | Oui (URI, méthodes JSON-RPC, corps) | Oui (URI `/mcp`, méthode HTTP) | l'URI et la méthode HTTP sont dans http.log |
| REBINDING_DNS | Oui (en-tête Host) | Oui (champ `host` vs `id.resp_h`) | le Host est journalisé par Zeek |
| AUTH_ABSENTE | Oui (en-têtes de la requête) | Conditionnel | http.log ne journalise PAS l'en-tête Authorization par défaut ; détectable seulement si un script Zeek le journalise |
| INVENTAIRE_OUTILS_EXPOSE | Oui (method == tools/list dans le corps) | Non | le corps JSON-RPC n'est pas dans http.log |
| Graphe agents/outils | Oui (clientInfo, tools/list, tools/call) | Non | ces informations sont dans le corps JSON-RPC |

Conclusion honnête : Zeek http.log fournit une détection PARTIELLE (rebinding
DNS et inventaire des endpoints, auth sous condition). Il ne remplace pas
l'analyse du corps MCP, mais il est précieux comme source continue déjà en
place pour le rebinding et l'inventaire.

## Proposition (NON implémentée) : script Zeek complémentaire pour le corps MCP

Pour couvrir ce que http.log ne voit pas, on pourrait écrire un script Zeek
(`.zeek`) qui :

1. s'abonne à l'évènement `http_entity_data` pour reconstituer le corps des
   requêtes et réponses HTTP vers les endpoints MCP (`/mcp`, `/sse`,
   `/messages`) ;
2. extrait le JSON-RPC du corps (champ `method`), identique à ce que fait
   `mcp_common.extraire_json_rpc` ;
3. journalise dans un flux dédié `mcp.log` les champs : `method` MCP,
   `clientInfo`, présence d'un en-tête d'autorisation, liste d'outils des
   réponses `tools/list` ;
4. éventuellement journalise l'en-tête `Authorization` (présence seulement,
   jamais la valeur) pour permettre AUTH_ABSENTE de façon fiable.

Ce flux `mcp.log` serait ensuite lu par un futur `analyzer/zeek_mcp_parser.py`
réutilisant `mcp_common.evaluer_requete`, ce qui porterait la couverture Zeek
au niveau de l'analyseur PCAP. Cette piste n'est pas implémentée ici ; elle est
laissée comme travail proposé, à discuter.

## Générer de vrais journaux Zeek (étape soumise à accord)

Le PCAP de démonstration étant forgé (sans poignée de main TCP complète), Zeek
n'en tire pas de `http.log` exploitable. Il faut une capture issue des
conteneurs réels. Le téléchargement de l'image Docker Zeek et l'exécution des
conteneurs relèvent de l'installation lourde soumise à accord. Procédure une
fois l'accord donné (image à version figée, conteneur jetable, nettoyage) :

```bash
df -h /                                  # vérifier l'espace avant
docker run --rm -v "$PWD:/data" -w /data zeek/zeek:<version-figée> \
    zeek -C -r capture-reelle.pcap LogAscii::use_json=T
docker rmi zeek/zeek:<version-figée>     # nettoyage, noter taille et version
```
