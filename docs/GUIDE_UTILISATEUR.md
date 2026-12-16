# Guide utilisateur de MCP-RachiDAR

Aucune connaissance de MCP n'est nécessaire. Comptez 15 minutes.

## 1. À quoi ça sert

Un **serveur MCP** est une porte par laquelle une intelligence artificielle utilise vos outils et vos
données. N'importe quel collègue peut en ouvrir une sur son poste, sans le dire, souvent sans serrure.
MCP-RachiDAR est le gardien dans le couloir : il regarde passer le trafic et signale les portes
ouvertes. Il n'ouvre rien, ne bloque rien, n'envoie rien.

## 2. Installer

Il faut Linux, Python 3.10 ou plus récent et `git`. C'est le seul moment où un terminal est nécessaire :

```bash
git clone https://github.com/AGRO-Rachidi/MCP-RachiDAR.git
cd MCP-RachiDAR
./mcp-rachidar installer
```

Une icône **MCP-RachiDAR** apparaît dans vos applications. Double-cliquez dessus : une page s'ouvre dans
votre navigateur et vous pose deux questions.

1. **Où l'installez-vous ?** En cas de doute, gardez « Sur mon ordinateur ».
2. **Votre compte** : un nom et un mot de passe de 12 caractères au moins.

La page affiche ensuite un **code de secours**. Notez-le sur papier : il sert si vous oubliez votre mot de
passe, et ne sera plus jamais affiché.

*Sur un serveur sans écran :* `./mcp-rachidar compte ajouter VOTRE-NOM administrateur`, puis
`./mcp-rachidar tableau`.

## 3. Essayer

Sur l'accueil, cliquez **Voir une démonstration**. L'outil analyse un exemple fourni et ouvre la page
**Points à regarder**. Un bandeau orange rappelle que ce n'est pas votre réseau. Sous chaque point, cliquez
**Que faire ?**.

## 4. Analyser votre réseau

**D'abord, obtenez l'accord écrit du responsable du réseau** et lisez [PRIVACY.md](../PRIVACY.md).

*Vous avez un fichier de capture* (`.pcap` ou `.pcapng`, par exemple de Wireshark) : sur l'accueil, cliquez
**Analyser une capture**, ou glissez le fichier dessus. 500 Mo au plus. L'outil travaille sur une copie,
effacée à la fin ; votre fichier ne bouge pas.

*Vous voulez surveiller en direct* :

1. Sur l'accueil, cliquez **Surveiller en direct** (compte administrateur).
2. Choisissez la carte réseau. La plus probable est en premier.
3. Répondez aux trois questions : avez-vous l'accord, les personnes sont-elles informées, combien de temps
   garderez-vous les résultats ? Vos réponses sont datées et gardées.
4. Votre ordinateur ouvre SA fenêtre de mot de passe. C'est normal : écouter le réseau demande ce droit.
   L'outil ne voit pas ce mot de passe.
5. « Surveillance en cours » s'affiche. Les résultats arrivent toutes les 30 secondes environ.
6. Pour finir, cliquez **Arrêter**. Quitter l'outil par son icône arrête aussi la surveillance ; fermer
   seulement la page ne l'arrête pas.

Pendant une surveillance, l'analyse d'un fichier est refusée : les deux résultats se mélangeraient.

*Sur un serveur sans écran*, dans un terminal : `./mcp-rachidar surveiller eth0` (nom de la carte :
`ip -br link`).

> **Important.** Une machine ordinaire ne voit que SON trafic. Pour voir tout le réseau, l'équipe réseau
> doit lui envoyer une copie du trafic (« port miroir »). Sinon, « rien trouvé » veut seulement dire
> « rien trouvé sur cette machine ».

## 5. Dire ce qui est normal chez vous

Sans cela, l'outil ne peut pas distinguer un serveur autorisé d'un serveur caché. Page **Ce qui est
autorisé**, bouton **Ajouter un serveur** : nom, adresse, port, responsable, outils permis. Plus rapide
encore : sous un point « Serveur absent de la politique », **Autoriser ce serveur** remplit le formulaire.

Trois règles simples :

- **parlez au responsable avant d'ajouter** ; un serveur ajouté n'est plus signalé ;
- le responsable n'est jamais la personne qui demande l'autorisation ;
- l'ajout compte à partir de la **prochaine** analyse.

L'outil garde les anciennes versions dans `policy/historique/`. Pour aller plus loin :
[ECRIRE_SA_POLITIQUE.md](ECRIRE_SA_POLITIQUE.md).

## 6. Traiter un point

| Niveau | Quand agir |
|---|---|
| CRITIQUE | maintenant |
| HAUTE | aujourd'hui |
| MOYENNE | cette semaine |
| BASSE | à l'occasion |

Ces délais sont une proposition : adaptez-les. Puis, sous le point :

- **C'est réglé** : dites ce que vous avez fait. Si l'outil revoit le problème, le point revient tout seul.
- **C'est normal chez nous** : dites pourquoi, et qui en est responsable. L'accord dure 30 jours (90 au
  plus) et tombe si la situation change. Pour un point HAUTE ou CRITIQUE, un second administrateur doit
  valider.

Rien n'est effacé : **Déjà traités** montre ces points, et vous pouvez annuler. Deux pièges :

- **un point n'est pas une preuve d'attaque** : le plus souvent, c'est un projet mal configuré ;
- **un poste signalé n'est pas un coupable** : il est souvent victime d'une page web piégée. Parlez à son
  utilisateur, ne l'accusez pas.

Les fiches détaillées : [FICHES_ANALYSTE.md](FICHES_ANALYSTE.md).

## 7. Travailler à plusieurs

Page **Comptes**, **Ajouter une personne**. Choisissez le plus petit rôle qui suffit :

| Rôle | Peut |
|---|---|
| Lecteur | voir les résultats, sans l'adresse des postes |
| Analyste | en plus : analyser, décider, exporter |
| Administrateur | en plus : changer la politique, les réglages et les comptes, isoler un serveur |

Vous recevez un code à donner à la personne. Sur la page de connexion, elle clique **Mot de passe oublié ?**,
entre ce code et choisit son mot de passe. Vous ne le connaissez jamais.

## 8. Changer un réglage

Page **Réglages**. Chaque réglage dit à quoi il sert et quelle est la valeur conseillée. Changez-en un à la
fois. Si un réglage affaiblit la détection, un bandeau orange vous le rappelle. **Rétablir** revient à la
valeur conseillée.

## 9. En cas de problème

| Ce que vous voyez | Ce qu'il faut faire |
|---|---|
| Mot de passe oublié | sur la page de connexion, **Mot de passe oublié ?** ; l'ordinateur demande d'abord son propre mot de passe |
| « Trop d'essais » | attendez le temps indiqué |
| La page ne s'ouvre pas | clic droit sur l'icône, **Arrêter**, puis double-clic |
| « Permission denied » en lançant `./mcp-rachidar` | `chmod +x mcp-rachidar` |
| « l'environnement Python n'a pas pu être créé » | `sudo apt install python3-venv` |
| Inventaire ou graphe vides | sans gravité ; pour les remplir : `./mcp-rachidar base demarrer`, puis `base remplir` |
| Aucun serveur vu | le trafic passe-t-il par cette machine (partie 4) ? est-il chiffré ? |
| Trop de points | ajoutez vos serveurs (partie 5) et vos noms internes (partie 8) |

Pour tout le reste : `./mcp-rachidar docteur` vérifie l'installation et dit comment réparer.

## 10. Mettre à jour, ranger, désinstaller

```bash
./mcp-rachidar mettre-a-jour     # montre les changements, demande avant, garde vos réglages
./mcp-rachidar purger            # efface les résultats trop anciens, après votre accord
./mcp-rachidar journal           # qui a fait quoi
./mcp-rachidar desinstaller      # explique quoi supprimer ; ne supprime rien
```

Une analyse ne supprime jamais la précédente : elle la range dans `logs/archives/`.
