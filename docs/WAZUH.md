# Envoyer les constats à Wazuh

Testé avec `wazuh-logtest`, manager 4.14.0 : 16 événements sur 16 reconnus (`docs/wazuh_9b3/`),
refait le 2026-12-11 après le changement de nom (`docs/wazuh_m10/`). Aucun agent Wazuh réel n'a été essayé.
NON testé : la lecture du fichier par un agent en fonctionnement (logcollector).

## 1. Sur la machine de MCP-RachiDAR

Après chaque analyse :

```bash
./mcp-rachidar siem
```

La commande n'écrit que les CHANGEMENTS (constat nouveau, aggravé ou clos) à la fin de
`logs/mcp-rachidar-constats-evenements.log`. La relancer sans changement n'ajoute rien. Pour la
relancer toutes les 5 minutes : `crontab -e`, puis (en adaptant le chemin) :

```
*/5 * * * * cd /chemin/MCP-RachiDAR && ./mcp-rachidar siem >/dev/null
```

## 2. Dire à Wazuh de lire ce fichier

Dans `/var/ossec/etc/ossec.conf` de cette machine (agent Wazuh), avant `</ossec_config>` :

```xml
<localfile>
  <log_format>json</log_format>
  <location>/chemin/MCP-RachiDAR/logs/mcp-rachidar-constats-evenements.log</location>
</localfile>
```

Puis : `sudo systemctl restart wazuh-agent`.

## 3. Sur le manager Wazuh

```bash
sudo cp rules/wazuh/mcp_rachidar_rules.xml /var/ossec/etc/rules/
sudo systemctl restart wazuh-manager
```

Niveaux : CRITIQUE 12, HAUTE 10, MOYENNE 7, BASSE 4, clôture 3. Les règles utilisent des numéros à
partir de 100700 : vérifiez qu'ils sont libres chez vous.

## Vérifier

Sur le manager, lancez `sudo /var/ossec/bin/wazuh-logtest` et collez une ligne du fichier : une règle
« MCP-RachiDAR » doit s'afficher. Rien ? Le chemin de l'étape 2 est faux, ou aucun constat n'a encore
changé d'état.
