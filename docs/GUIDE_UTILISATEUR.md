# Guide utilisateur de MCP-RachiDAR

Aucune connaissance de MCP n'est nécessaire. Comptez 15 minutes.

## 1. À quoi ça sert

Un **serveur MCP** est une porte par laquelle une intelligence artificielle utilise vos outils et vos
données. N'importe quel collègue peut en ouvrir une sur son poste, sans le dire, souvent sans serrure.
MCP-RachiDAR est le gardien dans le couloir : il regarde passer le trafic et signale les portes
ouvertes. Il n'ouvre rien, ne bloque rien, n'envoie rien.

## 2. Installer

Il faut Linux, Python 3.10 ou plus récent et `git`. Ouvrez un terminal :

```bash
git clone https://github.com/AGRO-Rachidi/MCP-RachiDAR.git
cd MCP-RachiDAR
./mcp-rachidar installer
```

Deux questions seulement : un nom d'utilisateur et un mot de passe (12 caractères au moins). Pendant
que vous tapez le mot de passe, rien ne s'affiche : c'est normal. Notez-le.

À la fin, chaque ligne `[ERREUR]` est suivie d'une flèche `->` : tapez ce qu'elle indique. Les lignes
`[CONSEIL]` sont facultatives.

## 3. Essayer

```bash
./mcp-rachidar demo
```

L'outil analyse une capture fournie, sans danger. Vous voyez des **constats** : ce qui ne va pas, ce que
ça veut dire, quoi faire. Les voir dans une page web :

```bash
./mcp-rachidar tableau
```

Ouvrez `http://127.0.0.1:5000` sur la même machine. Onglet **Constats**, puis **Que faire ?** sous un
constat. Pour arrêter : Ctrl et C dans le terminal.

## 4. Surveiller votre réseau

**D'abord, obtenez l'accord écrit du responsable du réseau** et lisez [PRIVACY.md](../PRIVACY.md).

*Vous avez un fichier de capture* (.pcap, par exemple de Wireshark) :

```bash
./mcp-rachidar analyser mon-fichier.pcap
```

*Vous voulez surveiller en direct.* Trouvez le nom de votre carte avec `ip -br link` (souvent `eth0`,
`enp3s0` ou `wlan0`), puis :

```bash
./mcp-rachidar surveiller eth0
```

Votre mot de passe Linux est demandé : seule la capture en a besoin.

> **Important.** Une machine ordinaire ne voit que SON trafic. Pour voir tout le réseau, l'équipe réseau
> doit lui envoyer une copie du trafic (« port miroir »). Sinon, « aucun problème trouvé » veut seulement
> dire « aucun problème sur cette machine ».

## 5. Dire ce qui est normal chez vous

Sans cela, l'outil ne peut pas distinguer un serveur autorisé d'un serveur caché.

```bash
./mcp-rachidar politique creer       # crée policy/ma_politique.yml
./mcp-rachidar politique verifier    # après chaque modification
```

Ouvrez le fichier avec un éditeur de texte : il contient ses propres explications. Laissé vide, il fait
signaler TOUS les serveurs vus : c'est votre liste de départ. Déclarez ceux que vous connaissez, enquêtez
sur les autres. Pour aller plus loin : [ECRIRE_SA_POLITIQUE.md](ECRIRE_SA_POLITIQUE.md).

## 6. Lire un constat

| Niveau | Quand agir |
|---|---|
| CRITIQUE | maintenant |
| HAUTE | aujourd'hui |
| MOYENNE | cette semaine |
| BASSE | à l'occasion |

Ces délais sont une proposition : adaptez-les. Deux pièges :

- **un constat n'est pas une preuve d'attaque** : le plus souvent, c'est un projet mal configuré ;
- **un poste signalé n'est pas un coupable** : il est souvent victime d'une page web piégée. Parlez à son
  utilisateur, ne l'accusez pas.

Les fiches détaillées : [FICHES_ANALYSTE.md](FICHES_ANALYSTE.md).

## 7. En cas de problème

Toujours commencer par : `./mcp-rachidar docteur`

| Ce que vous voyez | Ce qu'il faut faire |
|---|---|
| « Permission denied » en lançant `./mcp-rachidar` | `chmod +x mcp-rachidar` |
| « l'environnement Python n'a pas pu être créé » | `sudo apt install python3-venv` |
| Mot de passe du tableau de bord oublié | `./mcp-rachidar compte supprimer NOM`, puis `compte ajouter NOM administrateur` |
| « Compte verrouillé » | attendez 15 minutes |
| « Neo4j indisponible » | sans gravité ; pour l'inventaire : `./mcp-rachidar base demarrer`, puis `base remplir` |
| Aucun serveur vu | le trafic passe-t-il par cette machine (partie 4) ? est-il chiffré ? |
| Trop d'alertes | déclarez vos serveurs et vos noms internes (partie 5) |

## 8. Mettre à jour, désinstaller

```bash
./mcp-rachidar mettre-a-jour     # garde vos réglages, comptes et politique
./mcp-rachidar desinstaller      # explique quoi supprimer ; ne supprime rien
```

Une analyse ne supprime jamais la précédente : elle la range dans `logs/archives/`.
