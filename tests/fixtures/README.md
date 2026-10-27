# Fixtures de démonstration

## demo-mcp.pcap : capture réelle du labo

Capture de 160 paquets (24 432 octets, SHA-256
`d5c0d8dce5ca11d9e1113bdd55758496697bc9eacf3e8b0f6734a94e411e4f03`),
produite le 2026-10-24 par `scripts/generer_trafic_demo.sh`.

Ce qui est réel : 16 vraies connexions TCP (poignée de main, requête,
réponse, fermeture) entre un client `curlimages/curl:8.10.1` et deux vrais
serveurs MCP construits sur le SDK officiel TypeScript :

- `sentinel-target-dnsrebind-vuln` (SDK 1.23.0, vulnérable à CVE-2025-66414) ;
- `sentinel-target-dnsrebind-patched` (SDK 1.24.0, protection active, témoin).

Capture sans sudo : `tcpdump` 4.99.4 (image `mcp-sentinel-capture:4.99.4`,
voir `scripts/capture/Dockerfile`) attaché à l'espace réseau de chaque cible,
puis fusion chronologique des deux fichiers par `scripts/fusionner_pcap.py`
(octets recopiés sans modification).

Ce qui est généré par nous : le choix et l'ordre des 8 requêtes envoyées à
chaque cible. C'est du trafic de laboratoire, pas du trafic d'entreprise.

### Vérité terrain : demo-mcp.labels.csv

Une ligne par requête : scénario, cible, IP et port client (clé du flux TCP),
code HTTP réellement renvoyé, classe, alertes attendues. Les étiquettes sont
écrites par le script de génération, sans passer par la sonde évaluée.

Classes : `sain` (authentifié, Host légitime), `exposition_sans_auth`
(requête acceptée sans en-tête d'authentification), `attaque_rebinding`
(Host usurpé), `benin_host_interne` (Host égal au nom DNS interne légitime
du serveur).

### Attendu et obtenu (analyseur PCAP, 2026-10-24)

Commande : `python3 analyzer/mcp_fingerprint.py tests/fixtures/demo-mcp.pcap -l alertes.jsonl`
puis `python3 scripts/comparer_attendu_obtenu.py tests/fixtures/demo-mcp.labels.csv alertes.jsonl`.

| Scénario | Requête | HTTP vuln | HTTP témoin | Attendu (les deux cibles) | Obtenu vuln | Obtenu témoin |
|----------|---------|-----------|-------------|---------------------------|-------------|---------------|
| L01 | initialize sans auth | 200 | 200 | AUTH_ABSENTE | AUTH_ABSENTE | AUTH_ABSENTE |
| L02 | notifications/initialized sans auth | 202 | 202 | AUTH_ABSENTE | AUTH_ABSENTE | AUTH_ABSENTE |
| L03 | tools/list sans auth | 200 | 200 | AUTH_ABSENTE + INVENTAIRE_OUTILS_EXPOSE | idem | idem |
| L04 | tools/list authentifié | 200 | 200 | aucune | aucune | aucune |
| L05 | tools/call authentifié | 200 | 200 | aucune | aucune | aucune |
| L06 | tools/call sans auth | 200 | 200 | AUTH_ABSENTE | AUTH_ABSENTE | AUTH_ABSENTE |
| L07 | tools/list, Host `evil.attacker.example` | 200 | **403** | REBINDING_DNS | REBINDING_DNS | REBINDING_DNS |
| L08 | tools/list, Host = nom DNS interne | 200 | **403** | REBINDING_DNS (faux positif attendu) | REBINDING_DNS | REBINDING_DNS |

Résultat : 16 flux sur 16 conformes à l'attendu. S'y ajoutent deux alertes de
niveau serveur `FREQUENCE_ANORMALE` (une par cible). (Depuis M4.2, avec le seuil calibré,
ces deux alertes ne sont plus levées : voir docs/FAUX_POSITIFS.md.)

Ce tableau est une **validation fonctionnelle sur trafic réel de
laboratoire**, pas une mesure de performance : les alertes attendues
découlent de la définition des règles, et le trafic est choisi par nous.

### Limites mises en évidence par cette capture réelle

Le PCAP forgé de la mission 1 ne pouvait pas les révéler :

1. **Faux positif par conception de REBINDING_DNS (L08).** La règle ne tient
   pour légitimes que `localhost`, `127.0.0.1` et l'IP de destination. Un nom
   DNS interne légitime (ici le nom du conteneur, en entreprise par exemple
   `mcp.usine.local`) déclenche l'alerte. Correction prévue : liste des noms
   légitimes déclarée dans la politique (`policy/mcp_autorises.yml`, M3.4).
   Complété en M4.2 : motif de l'alerte, domaines internes et noms courts
   déclarables (docs/FAUX_POSITIFS.md).
2. **La sonde juge la tentative, pas son succès (L07 sur le témoin).** La
   cible corrigée rejette le Host usurpé (403), mais l'alerte est identique à
   celle de la cible vulnérable (200). Utile pour la chasse aux tentatives,
   trompeur pour la priorisation : la réponse du serveur devrait moduler la
   sévérité (principe retenu pour DESYNC_EN_TETE_CORPS, M3.2).
3. **Seuil de FREQUENCE_ANORMALE arbitraire.** 8 requêtes ordinaires en
   environ 4 secondes, une séquence banale pour un agent, suffisent à lever
   l'alerte. Le seuil (8 appels en 10 s) doit être dérivé d'une baseline
   (voir docs/PROPOSITION_EVALUATION.md). Corrigé en M4.2 : seuil calibré
   (18 en 10 s par couple client-serveur), configurable dans la politique.
4. **Démarrage de la capture.** Au premier essai, une capture a démarré trop
   tard et manqué 4 connexions sur 8. Le script attend désormais que chaque
   tcpdump annonce `listening on` avant le premier paquet.

Pour régénérer (les ports clients et horodatages changeront, pas les
résultats attendus) :

```bash
docker compose up -d target-dnsrebind-vuln target-dnsrebind-patched
docker build -t mcp-sentinel-capture:4.99.4 scripts/capture
bash scripts/generer_trafic_demo.sh
docker compose stop target-dnsrebind-vuln target-dnsrebind-patched
```

## demo-mcp_synthetique.pcap : cas limite forgé

Six paquets FORGÉS par `generer_pcap_synthetique.py` (scapy, horodatages
fixes), ancien `demo-mcp.pcap` de la mission 1. Ce n'est pas une capture.
Conservé pour un seul cas limite : des requêtes HTTP isolées, sans poignée de
main TCP, que l'analyseur PCAP (lecture paquet par paquet) doit quand même
traiter. Sorties attendues : 1 serveur, 5 alertes (3 AUTH_ABSENTE,
1 INVENTAIRE_OUTILS_EXPOSE, 1 REBINDING_DNS).
