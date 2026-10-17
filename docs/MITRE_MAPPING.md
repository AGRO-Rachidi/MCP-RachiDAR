# Correspondance MITRE ATT&CK / ATLAS — MCP-SENTINEL

> **Objet de ce document.** Le README reconnaît que « les codes de technique
> MITRE ATT&CK utilisés dans les règles Sigma sont des approximations ».
> Ce fichier lève cette autocritique en formalisant, règle par règle, la
> correspondance proposée, son **niveau de confiance**, sa justification, et
> en documentant explicitement le **vide taxonomique** que MCP-SENTINEL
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
2. **Namespace interne `mcp-sentinel.*`** : identifiant stable propre au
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
| `mcp_auth_absente.yml` | `AUTH_ABSENTE` | `mcp-sentinel.mcp001` | T1190 Exploit Public-Facing Application (**Moyen**) | AML.T0049 (**Moyen**) | Initial Access |
| `mcp_rebinding_dns.yml` | `REBINDING_DNS` | `mcp-sentinel.mcp002` | T1557 Adversary-in-the-Middle (**Faible**) + T1189 Drive-by Compromise (**Moyen**) | — | Initial Access / Credential Access |
| `mcp_confused_deputy.yml` | `INVENTAIRE_OUTILS_EXPOSE` | `mcp-sentinel.mcp004` | T1213 Data from Information Repositories (**Faible**) + T1548 Abuse Elevation Control Mechanism (**Moyen**) | AML.T0053 LLM Plugin Compromise (**Moyen**) | Collection / Privilege Escalation |
| `mcp_tls_observe.yml` | `MCP_TLS_OBSERVE` | `mcp-sentinel.mcp003` | T1590 Gather Victim Network Information (**Faible**) | AML.T0049 (**Faible**) | Reconnaissance |

## 3. Justification par vecteur

### `mcp-sentinel.mcp001` — Absence d'authentification (CVE-2025-49596)
Le serveur MCP accepte une requête privilégiée sans jeton. Du point de vue
ATT&CK c'est un accès initial sur une application exposée (**T1190**), d'où
le rattachement. Nuance : T1190 suppose l'exploitation d'une *vulnérabilité
logicielle* ; ici il s'agit d'une *absence de contrôle* — proche mais pas
identique, donc confiance **Moyen**. ATLAS AML.T0049 couvre l'exploitation
d'application exposée côté système IA.

### `mcp-sentinel.mcp002` — Rebinding DNS (CVE-2025-66414)
L'attaque fait parler le navigateur d'une victime à un serveur MCP local via
un domaine dont le DNS a été réassigné. T1557 (AitM) est souvent cité pour le
rebinding mais décrit mal le mécanisme (pas d'interception de flux ici) :
confiance **Faible**. T1189 (Drive-by) rend mieux le déclenchement par page
malveillante : confiance **Moyen**. Aucune technique ATLAS pertinente.

### `mcp-sentinel.mcp004` — Confused deputy MCP (CVE-2026-49257)
Un appelant non authentifié détourne l'autorité de confiance du serveur MCP
vis-à-vis d'un backend (Apache Pinot). T1213 ne capte que l'aspect
« collecte de données » : **Faible**. T1548 (abus de mécanisme d'élévation)
rend mieux le détournement d'autorité : **Moyen**. ATLAS AML.T0053 (LLM
Plugin Compromise) est le plus proche côté IA.

### `mcp-sentinel.mcp003` — Observation TLS (couverture chiffrée)
Pure reconnaissance par métadonnées (SNI/JA3) ; T1590 convient à la collecte
d'informations réseau, mais appliqué ici à la sonde défensive : **Faible**.

## 4. Proposition soumise aux référentiels

MCP-SENTINEL propose que les quatre identifiants `mcp-sentinel.mcp00x`
servent de base de discussion à une future sous-matrice « Model Context
Protocol » dans ATLAS. Dans les règles Sigma, seuls les tags des namespaces
reconnus (`attack.*`, `cve.*`) sont conservés, pour que `sigma check` reste
sans avertissement. La correspondance complète (techniques approchées,
confiance, namespace interne, ATLAS) vit dans ce document, qui en est la
source unique. Ce choix est délibéré et tracé, et non une erreur de citation.
