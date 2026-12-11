# Déployer le tableau de bord de façon sûre (M10.2)

Pour l'administrateur qui installe MCP-RachiDAR. Modèle de menace :
docs/MODELE_DE_MENACE_OUTIL.md ; preuves : docs/autopentest_m10/.

## Ce qui protège le tableau de bord

| Protection | Contre quoi | Réglage |
|---|---|---|
| Écoute sur 127.0.0.1 par défaut | accès depuis le réseau | `FLASK_HOST` |
| Contrôle de l'en-tête Host (421 sinon) | rebinding DNS : une page web piégée qui fait passer son domaine pour le tableau de bord | `FLASK_HOTES` (défaut `127.0.0.1,localhost`) ; y ajouter le nom réel s'il est servi sous un nom |
| Authentification, mots de passe hachés (scrypt), verrouillage 15 min après 5 échecs sur un compte depuis une adresse, ou 20 échecs depuis une adresse tous comptes confondus | accès sans compte, devinette de mot de passe | comptes dans `secrets/comptes.json` (ou `MCP_RACHIDAR_COMPTES`), jamais versionné, droits 600 |
| Rôles : lecteur < analyste (surveiller, inventorier) < administrateur (isoler) | un compte de consultation qui agit | rôle choisi à la création du compte |
| Session sûre : cookie `HttpOnly`, `SameSite=Strict`, `Secure` en TLS, renouvelée à la connexion, 8 h au plus ; coupée aussitôt si le compte est supprimé ou son mot de passe changé | vol ou fixation de session | `FLASK_SECRET_KEY` dans `.env` (sinon clé tirée au hasard à chaque démarrage) |
| Jeton CSRF et contrôle de l'origine sur toute action | une page piégée qui fait agir la session de l'analyste | automatique |
| En-têtes : CSP stricte (aucun script en ligne ni venu d'un tiers), cadrage interdit, `nosniff`, pas de référent | injection de script, détournement de clic | automatique |
| Aucun script tiers : vis.js copié en local, empreintes vérifiées | bibliothèque modifiée sur un CDN | `dashboard/static/vendor/vis-4.21.0/PROVENANCE.md` |
| Entrées validées (400), messages d'erreur génériques | erreurs 500, fuite de détails internes | automatique |
| Intermédiaire Docker limité | le tableau de bord ne parle plus au démon Docker (équivalent administrateur) : il ne peut qu'arrêter un conteneur de la liste autorisée, par un socket Unix réservé à son propriétaire | `dashboard/intermediaire_docker.py`, `MCP_INTERMEDIAIRE_SOCKET` |
| TLS | écoute du trafic du tableau de bord | `FLASK_TLS_CERT`, `FLASK_TLS_CLE` |

## Mise en service

0. Retirer un compte plus tard : `python3 scripts/gerer_utilisateurs.py supprimer alice`.
1. Créer les comptes (mot de passe saisi sans écho, 12 caractères au moins) :
   `python3 scripts/gerer_utilisateurs.py ajouter alice analyste`
2. Mettre une clé de session stable dans `.env` : `FLASK_SECRET_KEY=` suivie d'une
   valeur aléatoire longue (par exemple `python3 -c "import secrets;print(secrets.token_hex(32))"`).
3. Pour l'action « isoler » seulement : lancer l'intermédiaire avec un compte du
   groupe docker, SÉPARÉ de celui du tableau de bord :
   `MCP_INTERMEDIAIRE_GROUPE=mcp-rachidar python3 dashboard/intermediaire_docker.py`,
   où `mcp-rachidar` est un groupe qui contient les deux comptes (sans cette variable,
   seul le compte qui lance l'intermédiaire peut s'en servir).
4. Lancer le tableau de bord (sans accès à Docker) : `python3 dashboard/app.py`.
5. En TLS : `FLASK_TLS_CERT=... FLASK_TLS_CLE=... python3 dashboard/app.py`.

## Limites assumées

- Serveur de développement de Flask : pour un usage réel, le placer derrière un
  serveur web de production (hors du périmètre de la mission 10).
- Verrouillage en mémoire : remis à zéro à chaque redémarrage.
- Pas de journal d'audit des actions infalsifiable : prévu en M11.2.
- Styles en ligne encore permis par la CSP (attributs `style` de la page et de vis.js).
- vis.js 4.21.0 n'est plus maintenu sous ce nom (migration à évaluer).
