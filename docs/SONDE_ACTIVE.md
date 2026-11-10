# Sonde active de confirmation (M9.1)

`analyzer/sonde_active.py`. Démonstration : `scripts/demo_sonde_active.sh`,
synthèse : `scripts/analyser_sonde_active.py`. Preuves : `docs/sonde_active_m9_1/`.

## Pourquoi une sonde active dans un outil passif

La sonde passive a deux angles morts majeurs, mesurés dans les missions
précédentes : le trafic chiffré sans point de terminaison TLS contrôlé (elle ne
voit que la poignée de main) et le serveur inactif (sans trafic, rien à voir).
La sonde active les comble en posant UNE question à un candidat : « es-tu un
serveur MCP ? ». Elle reste un complément : elle voit l'EXISTENCE d'un serveur,
jamais son USAGE (qui l'appelle, quels outils, avec quelle authentification).

## Ce qu'elle envoie, et rien d'autre

1. `POST server/discover` (révision 2026-07-28), méthode de découverte en lecture
   seule, avec les en-têtes `Mcp-Method` et `MCP-Protocol-Version` ;
2. si aucune preuve 2026-07-28 : `POST initialize` (époque héritée), puis `DELETE`
   de la seule session que cette requête vient d'ouvrir ;
3. sur un 401 ou 403 : `GET` du document de métadonnées de ressource protégée
   (RFC 9728) que la spécification d'autorisation MCP impose au serveur.

Jamais `tools/call`, jamais d'argument d'outil, jamais de jeton, jamais de
tentative d'authentification, jamais de redirection suivie. Vérifié sur 66
requêtes réelles (tableau ci-dessous) et par les tests.

## Critères de classement

Les critères de confirmation sont ceux du client officiel (SDK Python `mcp`
2.3.0, `mcp/client/_probe.py`, négociation du mode `auto`), pas les nôtres :

| Classe | Condition |
|---|---|
| `MCP_CONFIRME` | résultat `server/discover` avec `supportedVersions` et `capabilities` ; ou erreur `-32022` nommant les versions prises en charge ; ou résultat `initialize` avec `protocolVersion` et `capabilities` |
| `MCP_PROTEGE` | 401/403 avec défi `Bearer` ET document RFC 9728 servi par la cible, avec `resource` (requis par le RFC 9728) et `authorization_servers` (rendu obligatoire par la spécification MCP). Confiance MOYENNE : toute API OAuth peut servir ce document, il n'est pas propre à MCP |
| `NON_MCP` | la cible répond sans aucune preuve MCP |
| `INJOIGNABLE` | connexion refusée, délai dépassé, erreur TLS ou HTTP |
| `INDETERMINE` | la cible refuse sans dire pourquoi : 401 sans défi ni métadonnées, 421 « Invalid Host header » sans nom connu à réessayer, plafond atteint |
| `REFUSE_HORS_PLAGE` | adresse hors des plages autorisées : RIEN n'est envoyé |

`INDETERMINE` est un AJOUT aux quatre classes de la feuille de route : sans lui,
un serveur qui refuse de répondre serait rangé à tort en `NON_MCP`. Choix soumis
au superviseur.

Sources vérifiées (consultées le 2026-11-09) :
- spécification MCP 2026-07-28, Authorization :
  https://modelcontextprotocol.io/specification/2026-07-28/basic/authorization
  (« MCP servers MUST implement OAuth 2.0 Protected Resource Metadata ») ;
- spécification MCP 2026-07-28, Authorization Server Discovery :
  https://modelcontextprotocol.io/specification/2026-07-28/basic/authorization/authorization-server-discovery
  (`resource_metadata` dans `WWW-Authenticate`, sinon `/.well-known/oauth-protected-resource`
  au chemin du point MCP puis à la racine, dans cet ordre ; `authorization_servers`
  obligatoire) ;
- RFC 9728 : https://datatracker.ietf.org/doc/html/rfc9728 (`resource` REQUIRED,
  `authorization_servers` OPTIONAL, section 3.3 : métadonnées inutilisables si
  `resource` diffère de l'URL contactée, section 7.7 : précautions contre la SSRF) ;
- RFC 5737 : https://datatracker.ietf.org/doc/html/rfc5737 (192.0.2.0/24,
  TEST-NET-1, réservé à la documentation), utilisé comme adresse hors plage.

## Garde-fous

Une sonde active est un outil à double tranchant : bien réglée, elle confirme ;
mal réglée, c'est un scanner. Chaque garde-fou est testé
(`tests/test_sonde_active.py`, deux garde-fous cassés volontairement : chaque
fois un test échoue).

| Garde-fou | Mise en œuvre | Vérifié |
|---|---|---|
| Désactivée par défaut | `sonde_active.actif` doit valoir exactement `true` dans la politique | test ; la politique du dépôt la laisse à `false` |
| Plages autorisées | vérification AVANT l'ouverture du socket ; un nom n'est jamais résolu | 0 paquet sur 344 vers 192.0.2.10 dans la capture de la sonde |
| Débit | intervalle minimal global entre deux envois | écart minimal mesuré 1,000 s (configuré 1 s) |
| Plafond par cible | 6 requêtes au plus par (adresse, port) et par cycle | 2 au plus dans la démonstration |
| Traçabilité | une ligne JSON par requête envoyée ou refusée, avec heure d'envoi | journaux publiés |
| Lecture bornée | 64 Ko lus au plus par réponse | test (réponse de 256 Ko) |
| Anti-SSRF | une URL `resource_metadata` n'est suivie que si elle désigne la cible elle-même | test (URL vers 169.254.169.254 non suivie) |
| Pas d'auto-alerte, sans angle mort | les sondes passives n'écartent (en les comptant) QUE les échanges qui correspondent à une ligne du journal de la sonde : adresse ET port source, cible, envoi dans une fenêtre de 10 s | 12 alertes sans filtre, 0 avec le journal ; adresse usurpée : toujours détectée (test) |

Certificats : non vérifiés (serveurs internes souvent auto-signés). Acceptable
parce que la sonde n'envoie aucun secret : un intercepteur pourrait fausser la
classe, pas voler quoi que ce soit.

## Mesures dans le laboratoire (2026-11-09)

Deux cibles du SDK officiel `mcp` 2.3.0 : `target-mcp-2026` (HTTP, sans
authentification) et `target-mcp-2026-protege` (NOUVELLE, HTTPS servi par le
serveur lui-même, OAuth exigé, aucun jeton valide). Un service HTTP non MCP
jetable. Trafic ordinaire produit par le vrai client officiel (GÉNÉRÉ PAR NOUS).
Résultats identiques sur trois passages complets ; le tableau est celui du
dernier (`docs/sonde_active_m9_1/synthese.md`).

| Cible | Vue de la sonde PASSIVE | Classe ACTIVE | Requêtes |
|---|---|---|---|
| MCP en clair (6400) | AUTH_ABSENTE, INVENTAIRE_OUTILS_EXPOSE | MCP_CONFIRME (server/discover, 2026-07-28 ; Host par IP refusé en 421, accepté avec le nom déclaré) | 2 |
| MCP HTTPS protégé (6402) | TLS seulement (nom du serveur dans le SNI) | MCP_PROTEGE (401 Bearer, métadonnées au chemin du point MCP) | 2 |
| Service HTTP non MCP (8080) | une requête HTTP, aucune alerte | NON_MCP (501 aux deux méthodes) | 2 |
| Port fermé | rien | INJOIGNABLE (connexion refusée) | 1 |
| Adresse absente | rien | INJOIGNABLE (délai dépassé) | 1 |
| 192.0.2.10 (hors plage) | rien | REFUSE_HORS_PLAGE | 0 |

Balayage périodique (un cycle, 6 adresses x 3 ports, aucun candidat passif) :
les deux serveurs sont retrouvés, en 29 requêtes et 50 secondes.

**Limite mesurée** : refait SANS aucun nom connu dans la politique, le serveur
NON protégé devient `INDETERMINE`. Sa protection anti-rebinding refuse un Host
qui est une adresse IP (421), et la sonde n'a aucun nom à proposer. Le serveur
protégé, lui, reste identifié : le SDK vérifie l'authentification AVANT le Host,
et son document de métadonnées (servi sans contrôle du Host) révèle même son nom
interne. Conséquence pratique : la découverte active d'un serveur fantôme non
protégé dépend d'un nom, venu de la sonde passive (SNI, Host observé) ou du DNS
(M9.2). C'est un argument de plus pour l'hybride.

**Défaut trouvé et corrigé (scores A et B)** : la sonde passive s'alertait sur
le trafic de NOTRE sonde active (Zeek, même capture) :

| Politique | Alertes passives sur le trafic de la sonde | Requêtes écartées |
|---|---|---|
| A : sans `adresses_source` | 12 (AUTH_ABSENTE 9, HOTES_MULTIPLES 1, SERVEUR_NON_DECLARE 2, dont un sur le service NON MCP) | 0 |
| B : politique du dépôt | 0 | 9 (comptées) |

La sonde PCAP, sur la même capture, donne exactement la même répartition en
score A (12) et 0 alerte en score B (17 messages HTTP, requêtes et réponses,
écartés et comptés). Correction : la
politique déclare les adresses sources de la sonde, que les trois sondes
passives (PCAP, Zeek, proxy) écartent en les comptant. Corpus de développement
inchangé (48/48 dans les quatre configurations).

**Révision demandée par le superviseur (point d'étape)** : écarter sur la seule
ADRESSE est contournable (un attaquant du réseau local usurpe l'adresse de la
sonde par empoisonnement ARP et devient invisible). Désormais, la sonde note le
port source de chaque requête (connexion ouverte AVANT la requête, pour qu'un
échec n'efface pas le port), et un échange n'est écarté que s'il correspond à
une ligne de son journal (`journaux` dans la politique). Nouvelle démonstration
(2026-11-10), même capture pour les trois lignes :

| Politique | Zeek | PCAP |
|---|---|---|
| aucun filtre | 12 alertes | 12 |
| adresse déclarée, sans journal | 12 (rien n'est écarté) | 12 |
| adresse + journal corrélé | **0** (9 requêtes écartées) | **0** |

Un premier passage avec le journal laissait 3 alertes : les essais en HTTP clair
vers le port TLS, coupés par le serveur, n'avaient pas de port source noté
(défaut de la sonde, corrigé). Test d'usurpation (même adresse, autre port
source ou autre instant) : l'attaquant reste détecté.

## Limites et risques

- **Existence, pas usage** : la sonde active ne voit ni les appelants ni les
  outils appelés, ni l'exploitation. Elle ne remplace pas la sonde passive.
- **Nom nécessaire** pour un serveur non protégé qui filtre le Host (mesuré).
- **Chemin** : seul `/mcp` est essayé par défaut (convention des SDK officiels) ;
  un serveur exposé ailleurs est `NON_MCP` tant que le chemin n'est pas déclaré
  (`chemins` dans la politique).
- **`MCP_PROTEGE` n'est pas spécifique** : une API OAuth quelconque y tomberait.
- **Masquage** : une simple usurpation d'adresse ne suffit plus (filtre corrélé
  au journal). Reste : un attaquant installé SUR la machine de la sonde, ou qui
  reprend exactement le port source et l'instant d'une requête journalisée
  (fenêtre de 10 s) ; et l'intégrité du journal lui-même (mission 10).
- **Trace chez la cible** : chaque sondage laisse une entrée dans les journaux
  du serveur ; `initialize` crée brièvement une session (fermée par `DELETE`).
- **Candidats « flux long »** : mesuré en M9.4 (docs/CLASSIFIEUR_TLS.md),
  l'heuristique « flux >= 30 s » rate presque tous les flux MCP du labo et
  retient des centaines de flux tiers par heure. RETIRÉE des critères par
  défaut (décision du superviseur), activable explicitement
  (`duree_longue`) ; la mesure reste publiée.
- **Une seule implémentation serveur** testée (SDK Python officiel) ; d'autres
  SDK et serveurs tiers : M9.6.

## Cadre juridique et d'exploitation

Sonder un système, même en lecture seule, est un acte. Avant d'activer la sonde
hors du laboratoire : accord écrit du responsable du réseau, plages limitées aux
systèmes de l'organisation, journal conservé. Le texte applicable selon le pays
(par exemple l'accès frauduleux à un système de traitement automatisé de données
en droit français) n'a pas été analysé par un juriste : NON VÉRIFIÉ, à faire
relire avant toute recommandation publique.
