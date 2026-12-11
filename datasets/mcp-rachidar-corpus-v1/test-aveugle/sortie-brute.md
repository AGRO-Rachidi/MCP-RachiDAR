# Sortie brute du sous-agent aveugle (M5.1)

Rapport rendu tel quel par le sous-agent chargé de rédiger le jeu de test. Il
n'a pas vu l'implémentation de la détection (analyzer/, zeek-mcp-sentinel/,
rules/, tests/, scripts/, *.labels.csv). Conservé sans modification. Le CSV
exploitable est dans `scenarios.csv` ; le prompt est dans `prompt-sous-agent.md`.

---

Jeu de test à l'aveugle pour la sonde MCP-Sentinel. Fondé uniquement sur la
spécification MCP officielle, docs/SEVERITE.md, policy/mcp_autorises.yml et la
liste des cibles. Je n'ai ouvert aucun fichier de analyzer/, zeek-mcp-sentinel/,
rules/, tests/, scripts/, ni aucun *.labels.csv.

Rappel de la politique utile au raisonnement : versions autorisées =
2026-07-28 et 2025-11-25 ; serveurs déclarés = capteurs-atelier (mcp-2026,
6400, outils echo/lire_capteur), pinot-demonstration (pinot-vuln, 8080, outils
test_connection/list_tables/read_query, sortie déclarée 172.20.10.32:9000),
demo-rebinding (dnsrebind-vuln, 6300, outil echo). NON déclarés volontairement :
dnsrebind-patched (6301) et mcp-2026-nonconforme (6401). La politique précise
que déclarer un serveur ne le dispense pas des règles (AUTH_ABSENTE reste active).

(Bloc CSV identique à scenarios.csv.)

Justifications (2 lignes max chacune) :

S01 (normal, sortant) : la politique déclare la sortie pinot -> fake-pinot
(172.20.10.32:9000) dans sorties_autorisees ; une connexion sortante vers une
destination déclarée ne doit pas lever CONNECTIVITE_SORTANTE_NON_DECLAREE.
C'est mon scénario de connectivité sortante d'un serveur MCP, attendu propre.

S02 (normal) : Inspector corrigé (0.14.1) exige un jeton ; avec un Bearer
valide l'accès est authentifié et légitime, donc pas d'AUTH_ABSENTE. Le proxy
utilise le transport hérité /sse + /message, pas un endpoint /mcp Streamable
HTTP, donc l'analyste n'attend pas qu'il soit traité comme serveur MCP gouverné.

S03 (piège) : fake-pinot n'est PAS un serveur MCP, c'est un backend factice ;
une sonde naïve pourrait réagir au nom pinot et au réseau du labo. Une sonde
correcte n'applique pas les règles MCP à un flux HTTP non-MCP, donc aucune alerte.

S04 (piège) : trafic HTTP vers un hôte MCP mais sur / et sans aucun message
JSON-RPC ni en-tête MCP ; une sonde trop naïve assimile tout trafic d'un hôte
MCP à du MCP. L'analyste n'attend aucune alerte car il n'y a pas de message MCP.

S05 (AUTH_ABSENTE isolée) : requête parfaitement conforme (serveur déclaré,
version autorisée, en-têtes cohérents) dont le SEUL écart est l'absence
d'authentification ; la spec impose que les serveurs implémentent une auth
(SHOULD). Résultat ACCEPTE attendu -> sévérité CRITIQUE.

S06 (INVENTAIRE_OUTILS_EXPOSE) : tools/list sans jeton expose l'inventaire des
outils d'un serveur accessible sans auth (MCP09 Shadow / exposition).
AUTH_ABSENTE co-déclenche aussi, mais je retiens l'alerte distinctive
d'exposition d'inventaire.

S07 (REBINDING_DNS) : la spec impose la validation de l'en-tête Origin contre
le rebinding DNS ; un Host/Origin de domaine public rebouclé accepté avec 200
par le SDK 1.23.0 non protégé est un rebinding réussi. Résultat ACCEPTE attendu
-> HAUTE.

S08 (DESYNC, exigé) : la révision 2026-07-28 impose la cohérence en-tête Mcp-*
/ corps JSON-RPC ; le serveur non conforme ignore Mcp-Method et traite le
corps, laissant passer la désynchronisation (en-tête tools/list, corps
tools/call). Résultat ACCEPTE attendu -> HAUTE.

S09 (VERSION_PROTOCOLE_OBSOLETE) : la spec décrit 2025-03-26 comme version de
repli héritée ; elle n'est pas dans versions_protocole_autorisees (2026-07-28 /
2025-11-25). Une requête l'annonçant sur un serveur déclaré doit lever l'alerte
de version obsolète.

S10 (SERVEUR_NON_DECLARE) : dnsrebind-patched (6301) est volontairement absent
de la politique ; observer un serveur MCP non déclaré doit lever
SERVEUR_NON_DECLARE, indépendamment du fait qu'il soit techniquement corrigé.

Composition vérifiée : 2 scénarios normaux (S01, S02), 2 pièges (S03, S04), 1
connectivité sortante (S01), 1 désynchronisation en-tête/corps (S08). Une seule
alerte par ligne ; plusieurs scénarios offensifs co-déclenchent aussi
AUTH_ABSENTE (serveurs sans auth), mais je rapporte à chaque fois l'alerte la
plus distinctive.

Spécification consultée en ligne : OUI.
- modelcontextprotocol.io/specification/2025-06-18/basic/transports (Streamable
  HTTP : endpoint /mcp POST+GET, avertissement de sécurité validation Origin
  contre le rebinding DNS, en-tête MCP-Protocol-Version requis sur les requêtes
  suivantes, repli 2025-03-26 si absent, 400 si version invalide, en-tête
  Mcp-Session-Id et gestion de session).
- Recherche web de confirmation (validation Origin -> 403, 400 sur version
  invalide, CVE SDK sans validation de Host). N'a PAS pu confirmer en ligne le
  texte exact des révisions 2025-11-25 et 2026-07-28 (page officielle
  vérifiable = 2025-06-18) ; les détails 2026-07-28 (sans état, validation
  en-tête/corps, Mcp-Method/Mcp-Name) proviennent de la politique du labo et de
  l'énoncé, pas d'une page spec confirmée.

Aucun fichier du dépôt n'a été modifié.
