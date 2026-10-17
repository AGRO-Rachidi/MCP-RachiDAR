# Fixtures de démonstration

## demo-mcp.pcap

Petit PCAP (quelques paquets, moins de 2 Ko) utilisé pour la démonstration et
la non-régression de l'analyseur.

Honnêteté sur son origine : ce PCAP est un trafic **fabriqué** par le script
`generer_pcap_demo.py` (paquets forgés avec scapy sur l'interface de bouclage
127.0.0.1). Ce n'est **pas** une capture issue des conteneurs cibles réels.
Nous l'avons choisi ainsi pour disposer d'une fixture déterministe, légère et
rejouable (horodatages fixes), sans dépendre de l'exécution de Docker.

Pour le régénérer à l'identique :

```bash
python3 tests/fixtures/generer_pcap_demo.py tests/fixtures/demo-mcp.pcap
```

Sorties attendues de l'analyseur sur cette fixture : 1 serveur MCP détecté,
5 alertes (3 AUTH_ABSENTE, 1 INVENTAIRE_OUTILS_EXPOSE, 1 REBINDING_DNS), et
côté graphe 1 AGENT_CONNECTE, 2 OUTIL_EXPOSE, 1 OUTIL_INVOQUE.

Pour produire une capture à partir du trafic réel des conteneurs (trafic tiers
au sens de notre labo : généré par les cibles, pas forgé), voir la procédure
`tcpdump` du README. Une telle capture n'est pas versionnée ici.
