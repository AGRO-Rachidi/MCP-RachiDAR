# Étude de faisabilité : lire le texte clair MCP sur l'hôte par eBPF (M9.4)

Statut : ÉTUDE ÉCRITE SEULEMENT. Rien n'est implémenté ; aucune décision
d'implémentation sans accord d'AGRO (feuille de route, M9.4). Sources
consultées le 2026-11-09.

## La question

Sans point de terminaison TLS contrôlé, aucune sonde réseau ne lit le contenu
MCP (objection 1). Sur l'hôte, en revanche, le texte clair existe un instant :
juste avant le chiffrement (écriture) et juste après le déchiffrement
(lecture), dans la bibliothèque TLS du processus. eBPF permet d'attacher des
sondes à ces fonctions (sondes en espace utilisateur) et d'en copier le tampon,
sans proxy ni certificat.

## Outils existants (vérifiés à la source)

| Outil | Ce qu'il intercepte | Conditions | Licence |
|---|---|---|---|
| `sslsniff` (BCC) | fonctions d'écriture et de lecture d'OpenSSL, GnuTLS et NSS ; filtres par PID, UID, commande ; bibliothèque supplémentaire en option | droits élevés (eBPF) ; données tronquées au-delà d'un tampon fixe (exemple officiel : « TRUNCATED, 798 bytes lost ») | Apache-2.0 |
| eCapture | texte clair d'OpenSSL, LibreSSL, BoringSSL, GnuTLS, NSS/NSPR, et des programmes Go | Linux x86_64 noyau 4.18 ou plus (aarch64 : 5.5) ; « root privileges or specific Linux capabilities » ; ni Windows ni macOS | Apache-2.0 |

Sources : https://github.com/iovisor/bcc/blob/master/tools/sslsniff_example.txt,
https://github.com/gojue/ecapture (README), licences lues par l'API GitHub
(https://github.com/gojue/ecapture/blob/master/LICENSE,
https://github.com/iovisor/bcc/blob/master/LICENSE.txt).

## Ce que cela donnerait pour les piles MCP du laboratoire

Toutes les lignes ci-dessous sont des HYPOTHÈSES NON VÉRIFIÉES dans le
laboratoire (aucun essai : pas d'implémentation sans décision).

| Pile | Bibliothèque TLS probable | Interceptable ? |
|---|---|---|
| SDK Python officiel (CPython, module `ssl`) | OpenSSL du système, liée dynamiquement | probablement, par les deux outils |
| SDK TypeScript sur Node.js | OpenSSL embarqué dans l'exécutable `node` | à vérifier : il faut viser l'exécutable, pas une bibliothèque partagée |
| SDK Go | `crypto/tls` de Go | annoncé par eCapture (« Go TLS programs ») |
| Clients de bureau sur Electron ou Chromium | BoringSSL lié statiquement | à vérifier, difficile en pratique |

## Coûts et risques

- **Droits** : root ou capacités équivalentes sur CHAQUE hôte surveillé. L'agent
  devient le composant le plus privilégié de l'outil, et une cible de choix.
- **Vie privée et minimisation** : la sonde voit TOUT le texte clair des
  processus visés : invites, documents, réponses, et les jetons d'accès en clair
  (en-tête `Authorization`). C'est l'opposé de la règle actuelle de
  MCP-RachiDAR (ne noter que la PRÉSENCE d'une authentification). Toute mise en
  œuvre devrait filtrer au plus près de la capture et ne garder que la méthode,
  le nom d'outil et la présence d'authentification.
- **Cadre juridique** : intercepter le contenu des échanges d'un poste de
  salarié relève de la surveillance des communications ; proportionnalité,
  information préalable et base légale sont à établir pays par pays. NON VÉRIFIÉ
  par un juriste.
- **Fragilité** : sondes liées aux symboles et aux versions des bibliothèques ;
  chaque mise à jour peut casser la capture sans bruit.
- **Portée** : Linux seulement (eCapture ne vise ni Windows ni macOS), alors
  que les postes clients sont souvent sous Windows ou macOS.

## Recommandation

Ne pas l'implémenter dans MCP-RachiDAR à ce stade. Ordre conseillé, du moins au
plus intrusif : journal du proxy inverse là où le TLS est terminé (M8.2) ; sonde
active pour l'existence des serveurs (M9.1) ; inventaire des postes par
osquery (M9.3) ; eBPF seulement en dernier recours, sur des SERVEURS MCP
appartenant à l'organisation (pas sur les postes des salariés), limité aux
processus déclarés, avec filtrage des contenus dès la capture. Si AGRO décide
de l'explorer : un essai de faisabilité limité au SDK Python officiel, dans le
laboratoire, mesurant ce qui est capté et ce qui est perdu (troncature).
