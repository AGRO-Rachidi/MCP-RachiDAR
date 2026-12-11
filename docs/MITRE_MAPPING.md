# Correspondance MITRE ATT&CK / ATLAS, MCP-RachiDAR

> **Objet de ce document.** Le README reconnaît que « les codes de technique
> MITRE ATT&CK utilisés dans les règles Sigma sont des approximations ».
> Ce fichier lève cette autocritique en formalisant, règle par règle, la
> correspondance proposée, son **niveau de confiance**, sa justification, et
> en documentant explicitement le **vide taxonomique** que MCP-RachiDAR
> contribue à combler. Il transforme une approximation subie en choix
> méthodologique traçable.

## 1. Pourquoi une approximation est inévitable (et assumée)

Au 17 octobre 2026, ni MITRE ATT&CK (menaces entreprise) ni MITRE ATLAS
(menaces spécifiques à l'IA) ne publient de technique dédiée aux vecteurs
propres au Model Context Protocol (absence d'authentification serveur MCP,
rebinding DNS sur transport MCP, confused deputy d'un serveur-outil MCP).
Ce vide a été identifié publiquement par la **Cloud Security Alliance (mai
2026)**. En conséquence, deux registres coexistent dans nos règles :

1. **Technique ATT&CK/ATLAS la plus proche** : rattachement à une technique
   existante, avec un niveau de confiance explicite. Utile pour l'ingénierie
   de détection (corrélation SIEM, Navigator), jamais présenté comme exact.
   Seuls ces rattachements, limités aux namespaces reconnus par sigma check
   (`attack.*`, `cve.*`), figurent comme tags dans les règles Sigma.
2. **Namespace interne `mcp-rachidar.*`** : identifiant stable propre au
   projet pour le vecteur MCP réel, indépendant des évolutions futures des
   référentiels. Il est documenté ici uniquement, et n'est pas injecté comme
   tag Sigma car les validateurs rejettent les namespaces inconnus. C'est la
   contribution taxonomique du travail.

Les niveaux de confiance : **Fort** (sémantique quasi identique),
**Moyen** (même tactique, technique partiellement applicable),
**Faible** (rattachement par défaut, en attente d'une technique MCP
officielle).

## 2. Tableau de correspondance

| Règle Sigma | Type d'alerte | Namespace interne | ATT&CK (confiance) | ATLAS (confiance) | Tactique |
|-------------|---------------|-------------------|--------------------|-------------------|----------|
| `mcp_auth_absente.yml` | `AUTH_ABSENTE` | `mcp-rachidar.mcp001` | T1190 Exploit Public-Facing Application (**Moyen**) | AML.T0049 (**Moyen**) | Initial Access |
| `mcp_rebinding_dns.yml` | `REBINDING_DNS` | `mcp-rachidar.mcp002` | T1557 Adversary-in-the-Middle (**Faible**) + T1189 Drive-by Compromise (**Moyen**) |, | Initial Access / Credential Access |
| `mcp_confused_deputy.yml` | `INVENTAIRE_OUTILS_EXPOSE` | `mcp-rachidar.mcp004` | T1213 Data from Information Repositories (**Faible**) + T1548 Abuse Elevation Control Mechanism (**Moyen**) | AML.T0053 LLM Plugin Compromise (**Moyen**) | Collection / Privilege Escalation |
| `mcp_tls_observe.yml` | `MCP_TLS_OBSERVE` | `mcp-rachidar.mcp003` | T1590 Gather Victim Network Information (**Faible**) | AML.T0049 (**Faible**) | Reconnaissance |
| `mcp_desync_en_tete_corps.yml` | `DESYNC_EN_TETE_CORPS` | `mcp-rachidar.mcp005` | T1190 Exploit Public-Facing Application (**Moyen**) |, | Initial Access (contournement de filtrage) |
| (politique, pas de règle Sigma dédiée) | `SERVEUR_NON_DECLARE` | `mcp-rachidar.mcp006` | aucune technique adaptée (gouvernance, pas une action adverse) |, | n/a |
| (politique) | `OUTIL_NON_AUTORISE` | `mcp-rachidar.mcp007` | aucune technique adaptée (écart de politique) |, | n/a |
| (politique) | `VERSION_PROTOCOLE_OBSOLETE` | `mcp-rachidar.mcp008` | aucune technique adaptée (hygiène de configuration) |, | n/a |
| `mcp_connectivite_sortante.yml` | `CONNECTIVITE_SORTANTE_NON_DECLAREE` | `mcp-rachidar.mcp009` | T1041 Exfiltration Over C2 Channel (**Faible**) + T1071 Application Layer Protocol (**Moyen**) |, | Exfiltration / Command and Control |
| `mcp_hotes_multiples.yml` | `HOTES_MULTIPLES` | `mcp-rachidar.mcp010` | T1189 Drive-by Compromise (**Moyen**) |, | Initial Access (usurpation Host / rebinding) |
| `mcp_externe_utilise.yml` | `MCP_EXTERNE_UTILISE` | `mcp-rachidar.mcp011` | T1567 Exfiltration Over Web Service (**Faible**) |, | Exfiltration |

## 3. Justification par vecteur

### `mcp-rachidar.mcp001`, Absence d'authentification (CVE-2025-49596)
Le serveur MCP accepte une requête privilégiée sans jeton. Du point de vue
ATT&CK c'est un accès initial sur une application exposée (**T1190**), d'où
le rattachement. Nuance : T1190 suppose l'exploitation d'une *vulnérabilité
logicielle* ; ici il s'agit d'une *absence de contrôle*, proche mais pas
identique, donc confiance **Moyen**. ATLAS AML.T0049 couvre l'exploitation
d'application exposée côté système IA.

### `mcp-rachidar.mcp002`, Rebinding DNS (CVE-2025-66414)
L'attaque fait parler le navigateur d'une victime à un serveur MCP local via
un domaine dont le DNS a été réassigné. T1557 (AitM) est souvent cité pour le
rebinding mais décrit mal le mécanisme (pas d'interception de flux ici) :
confiance **Faible**. T1189 (Drive-by) rend mieux le déclenchement par page
malveillante : confiance **Moyen**. Aucune technique ATLAS pertinente.

### `mcp-rachidar.mcp004`, Confused deputy MCP (CVE-2026-49257)
Un appelant non authentifié détourne l'autorité de confiance du serveur MCP
vis-à-vis d'un backend (Apache Pinot). T1213 ne capte que l'aspect
« collecte de données » : **Faible**. T1548 (abus de mécanisme d'élévation)
rend mieux le détournement d'autorité : **Moyen**. ATLAS AML.T0053 (LLM
Plugin Compromise) est le plus proche côté IA.

### `mcp-rachidar.mcp003`, Observation TLS (couverture chiffrée)
Pure reconnaissance par métadonnées (SNI/JA3) ; T1590 convient à la collecte
d'informations réseau, mais appliqué ici à la sonde défensive : **Faible**.

### `mcp-rachidar.mcp005`, Désynchronisation en-tête / corps (révision 2026-07-28)
Une requête dont `Mcp-Method` ou `Mcp-Name` contredit le corps vise à faire
autoriser par une passerelle (qui lit l'en-tête) une action que le serveur
exécutera (il lit le corps). Le mécanisme est celui de la contrebande de
requêtes HTTP, sans technique ATT&CK dédiée. T1190 couvre l'exploitation d'un
service exposé qui accepte une requête qu'il devrait rejeter : **Moyen**.
L'aspect « contournement d'un contrôle de sécurité » relèverait d'une
tactique d'évasion ; l'étiquette `attack.defense-evasion` est refusée par la
version de sigma check utilisée le 2026-10-24 (tactiques ATT&CK
réorganisées), elle n'est donc pas posée dans la règle. Voir docs/DESYNC.md.

### `mcp-rachidar.mcp009`, Connectivité sortante non déclarée (M4.9)
Un serveur MCP qui contacte une destination non prévue peut exfiltrer des
données (T1041, mais ici sans canal C2 avéré : **Faible**) ou relayer vers un
service non autorisé via un protocole applicatif (T1071 : **Moyen**). C'est la
catégorie « connectivité Internet non régulée » du guide NSA (page 14).
Limite : derrière un NAT ou un proxy, l'attribution du flux au serveur est
perdue.

### `mcp-rachidar.mcp010`, Plusieurs identités d'hôte pour un serveur (M4.6)
Un même (IP, port) contacté sous plusieurs en-têtes Host trahit une
usurpation d'hôte ou un rebinding DNS (le navigateur victime croit joindre un
domaine public, mais atteint une IP locale). T1189 (Drive-by Compromise) rend
le déclenchement par page malveillante : **Moyen**. Signal de corrélation,
pas de preuve ; un proxy inverse légitime peut présenter plusieurs noms.

### `mcp-rachidar.mcp011`, Usage d'un serveur MCP public (M9.2)
Un poste interne utilise un serveur MCP public du registre officiel (SNI ou
DNS). T1567 Exfiltration Over Web Service (ATT&CK v1.5, page consultée le
2026-11-09 : https://attack.mitre.org/techniques/T1567/) décrit l'usage d'un
service web externe légitime pour faire sortir des données. Confiance FAIBLE :
l'alerte observe l'usage d'un service, pas une exfiltration ; la plupart des
usages seront légitimes (outil d'IA non encore déclaré), d'où la liste blanche
`mcp_externes_autorises` de la politique.

### `mcp-rachidar.mcp006` à `mcp008`, Gouvernance (policy/mcp_autorises.yml)
Ces alertes signalent un écart entre le trafic et la politique de
l'organisation (serveur non déclaré, outil non autorisé, version obsolète).
Ce ne sont pas des actions adverses : les rattacher à une technique ATT&CK
serait trompeur. MCP-RachiDAR les laisse volontairement sans correspondance.
`SERVEUR_NON_DECLARE` correspond en revanche au risque MCP09 « Shadow MCP
Servers » de l'OWASP MCP Top 10 (voir docs/ETAT_DE_L_ART.md).

## 4. Proposition soumise aux référentiels

MCP-RachiDAR propose que les identifiants `mcp-rachidar.mcp00x`
servent de base de discussion à une future sous-matrice « Model Context
Protocol » dans ATLAS. Dans les règles Sigma, seuls les tags des namespaces
reconnus (`attack.*`, `cve.*`) sont conservés, pour que `sigma check` reste
sans avertissement. La correspondance complète (techniques approchées,
confiance, namespace interne, ATLAS) vit dans ce document, qui en est la
source unique. Ce choix est délibéré et tracé, et non une erreur de citation.
