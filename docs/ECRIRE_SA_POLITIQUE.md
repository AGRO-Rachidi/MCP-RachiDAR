# Écrire sa politique, de bout en bout (M9.7)

Pour un responsable sécurité ou un administrateur qui déploie MCP-RachiDAR.
Fichier d'exemple complet et commenté : `policy/exemple_entreprise.yml`
(entreprise FICTIVE « Aciéries du Val », domaine réservé `.invalid`), vérifié par
`tests/test_exemple_politique.py`.

## Pourquoi une politique

Les règles de détection disent si une requête est DANGEREUSE. Elles ne savent pas
si un serveur a le DROIT d'exister, si un outil a le droit d'être appelé, ni si un
nom d'hôte est le vôtre. Ces réponses appartiennent à l'organisation : elles
s'écrivent dans la politique, un fichier lisible, versionné et relu comme du code.

## Ce qui marche SANS politique, et ce qui l'exige

| Constat ou alerte | Sans politique | Avec politique |
|---|---|---|
| Accès sans authentification (ACCES_SANS_AUTH) | oui | oui |
| Requête contradictoire acceptée ou tentée (DESYNC) | oui | oui |
| Rafale de requêtes (FREQUENCE_ANORMALE) | oui, seuil par défaut de 18 requêtes en 10 s par couple (poste, serveur), calibré sur 5 séquences d'agent du laboratoire (`analyzer/mcp_common.py`) | oui, seuil `frequence` à calibrer chez vous |
| Usage d'un MCP public (MCP_EXTERNE_UTILISE) | oui | oui, plus la liste blanche `mcp_externes_autorises` |
| Rebinding DNS (REBINDING_CONFIRME, TENTATIVE_REBINDING) | **fonctionne mais inutilisable** : tout nom interne qui n'est ni une adresse IP ni localhost est pris pour un rebinding (faux positif L08, mesuré) | oui, avec `domaines_internes` et `noms_dns` |
| Rebinding en HTTPS : nom TLS inconnu vers un serveur déclaré (TENTATIVE_REBINDING, 9B.6) | **non** | oui (`serveurs` avec `ip` ou `noms_dns`, `domaines_internes`) |
| Serveur fantôme (SERVEUR_NON_DECLARE) | **non** | oui (`serveurs`) |
| Outil hors politique (OUTIL_INTERDIT_EXECUTE) | **non** | oui (`outils_autorises` du serveur) |
| Version obsolète (VERSION_OBSOLETE_ACCEPTEE) | **non** | oui (`versions_protocole_autorisees`) |
| Connexion sortante non déclarée (SORTIE_NON_DECLAREE) | **non** | oui (`sorties_autorisees`, par adresse IP) |
| Sonde active | **non** (désactivée par défaut) | oui (`sonde_active`, accord écrit requis) |
| Ne pas s'alerter sur sa propre sonde | **non** | oui (`adresses_source` ET `journaux`) |

## Les étapes, dans l'ordre

1. **Inventorier avant d'interdire.** Laissez tourner la sonde passive une à deux
   semaines SANS section `serveurs` : chaque serveur vu lève SERVEUR_NON_DECLARE,
   ce qui est justement la liste de départ. Complétez avec le balayage de la sonde
   active (après accord), l'agent de poste (osquery, serveurs stdio) et le tableau
   de couverture (docs/COUVERTURE.md). Le mode apprentissage prévu en mission 13
   (M13.8) proposera ce brouillon automatiquement.
2. **Déclarer chaque serveur légitime** (section `serveurs`) : nom, `noms_dns`,
   port, adresse IP si elle est fixe, et un **responsable joignable**. Un serveur
   sans responsable ne devrait pas être déclaré. **Donnez l'adresse IP dès qu'elle
   est fixe** : avec `ip`, le serveur n'est reconnu que par cette adresse ; sans
   `ip`, il est reconnu par ses `noms_dns`, or le nom est écrit par le client et
   peut donc être imité. `localhost` n'identifie jamais un serveur.
3. **Déclarer vos domaines internes** (`domaines_internes`). Sans eux, le rebinding
   est inutilisable (tout nom interne alerte). Ne mettez `noms_courts_internes:
   true` que si vos postes utilisent réellement des noms courts.
4. **Lister les outils autorisés** par serveur (`outils_autorises`), en partant
   des outils VUS (constats et inventaire du tableau de bord). Principe du moindre
   privilège : un outil d'écriture doit être une décision explicite.
5. **Fixer les versions acceptées** (`versions_protocole_autorisees`) : la
   révision 2026-07-28 et, pendant une migration, la dernière révision héritée.
6. **Déclarer les sorties** de chaque serveur (`sorties_autorisees`) **par adresse
   IP** : les flux sortants sont observés par adresse (conn.log) ; un nom d'hôte
   ne correspondrait à aucun flux réel.
7. **Décider des services MCP publics** autorisés (`mcp_externes_autorises`), avec
   le DPO (docs/DONNEES_PERSONNELLES.md).
8. **Calibrer la fréquence** (`frequence`) sur une semaine de votre trafic, et
   ajuster les **délais** (`delais` : fenêtre glissante en direct, 60 s par
   défaut ; clôture d'un constat sans nouvelle preuve, 24 h par défaut) à votre
   rythme d'analyse.
9. **Sonde active** : seulement après un accord écrit, plages limitées à vos
   réseaux, `adresses_source` et `journaux` renseignés (sinon la sonde s'alerte
   elle-même, ou bien un attaquant qui usurpe son adresse serait masqué).
10. **Rejouer une capture** de votre trafic avec la nouvelle politique et lire les
    constats : chaque constat restant doit être soit un vrai problème, soit un oubli
    de la politique à corriger.

## Entretien

- La page « Ce qui est autorisé » garde chaque ancienne version dans `policy/historique/` et note qui a
  changé quoi. Un fichier modifié à la main n'a pas d'historique, mais l'analyse suivante montre les
  différences. Relisez la politique à deux.
- Tout nouveau serveur MCP doit être déclaré AVANT sa mise en service ; un
  SERVEUR_NON_DECLARE est une question à poser à son propriétaire, pas une faute.
- Revoir `outils_autorises` à chaque mise à jour d'un serveur (de nouveaux outils
  apparaissent sans prévenir).

## Réglages acceptés, mais signalés

`politique verifier` et le tableau de bord affichent ATTENTION quand un réglage éteint en partie une
détection : domaine public déclaré interne (« com »), seuil de rafale plus de dix fois au-dessus de la valeur
conseillée, clôture en moins d'une heure, entrée sans port sur une adresse partagée, noms d'outils trop
ressemblants.

## Durée de conservation

```yaml
conservation:
  archives_jours: 90     # au-delà, ./mcp-rachidar purger propose d'effacer
```
