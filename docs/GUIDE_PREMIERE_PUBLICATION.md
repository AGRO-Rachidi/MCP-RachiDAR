# Guide de première publication (pour AGRO, 2026-12-10)

Ce que fait chacun, dans l'ordre, jusqu'à la mise en ligne du preprint. Règles vérifiées
sur les pages officielles d'arXiv les 2026-12-01, 2026-12-08 et 2026-12-10 ; une règle
marquée « à vérifier » doit être relue sur la page indiquée avant le dépôt.

## Ce que je fais (Claude Code)

- Rédaction en anglais, section par section, avec la version française pour toi.
- Chaque chiffre vérifié dans le dépôt, chaque référence lue à la source.
- Mise en forme LaTeX (format IEEE, deux colonnes), bibliographie, figures.
- Compilation et contrôle du PDF ; vérification des règles d'arXiv (longueur du
  résumé, caractères ASCII dans les métadonnées, police de 10 à 14 points, pas de
  numéros de ligne ni de filigrane).
- Archive des sources prête à déposer.

## Ce que toi seul peux faire

1. **Compte arXiv** à ton nom (déjà conseillé). Adresse électronique que tu acceptes de
   voir associée à l'article.
2. **Parrainage en cs.CR** : obligatoire pour un premier dépôt (règle du 21 janvier
   2026). Procédure : commencer un dépôt, recevoir le code de parrainage, l'envoyer à
   UN auteur à la fois parmi ceux des articles cités (lien « Which authors of this paper
   are endorsers? » sous chaque résumé arXiv). Le texte du courriel est prêt (en anglais,
   déjà fourni) ; il suffira d'y coller le résumé final.
3. **Question au support d'arXiv** sur un dépôt Zenodo antérieur (demandée par le
   superviseur). Si tu préfères ne pas attendre la réponse : ne pas déposer l'article
   sur Zenodo avant arXiv ; déposer seulement le CODE sur Zenodo (voir plus bas).
4. **Relire chaque section en français** et me dire ce qui ne te ressemble pas ou te
   paraît faux sur le fond. Le style anglais, c'est mon travail.
5. **Le dépôt lui-même** : c'est toi qui cliques, depuis ton compte.

## Les choix que j'ai faits pour toi, et pourquoi

- **Catégorie** : cs.CR (Cryptographie et sécurité) en principale, cs.NI (Réseaux) en
  secondaire : l'article est d'abord un travail de sécurité, mesuré sur le réseau.
- **Licence de l'article** : CC BY 4.0. La plus ouverte qui garde ton nom attaché à toute
  réutilisation ; la même que le corpus. Attention : sur arXiv, la licence choisie est
  définitive.
- **Titre** : « MCP-SENTINEL: Passive Network Discovery and Governance of Shadow and
  Vulnerable MCP Servers ». Forme « Système : ce qu'il fait », la plus répandue dans les
  grandes conférences de sécurité ; le nom de l'outil devient ce que les autres citent.
- **Affiliation** : « Independent Researcher, Benin ».
- **Déclaration d'assistance IA** : le texte du superviseur, mot pour mot, dans une
  section à part avant les références.

## Calendrier

| Date | Étape |
|---|---|
| 10 décembre | Plan et introduction |
| 11 au 18 décembre | Sections 2 à 12, une à la fois, relues par toi ; résumé en dernier |
| Dès que le résumé est figé | Toi : demande de parrainage |
| 18 et 19 décembre | Relecture complète, compilation, contrôle des règles d'arXiv |
| Jour du dépôt | Toi : dépôt sur arXiv |

**Heures du dépôt** (page « Availability of submissions » d'arXiv) : un dépôt reçu avant
**14 h, heure de New York**, soit **20 h à Cotonou** en décembre, est en général annoncé
le soir même à 20 h, heure de New York (2 h du matin à Cotonou), du lundi au jeudi ; un
dépôt du jeudi après 14 h jusqu'au lundi 14 h est annoncé le lundi soir. Aucune annonce
le vendredi ni le samedi. **À vérifier** : les reports pour les fêtes de fin d'année,
listés sur la même page.

## Le code : DOI sur Zenodo

Pour que le code soit citable et figé : relier le dépôt GitHub à Zenodo, puis publier une
« release » GitHub du tag v0.10-article ; Zenodo lui attribue un DOI, que l'article cite.
C'est le code qui reçoit un DOI, pas l'article : aucun conflit avec arXiv.

## Après la mise en ligne

- L'article peut être mis à jour (v2, v3) : chaque version reste visible.
- Soumission ensuite à une conférence ou une revue : la plupart acceptent un article
  déjà sur arXiv, mais certaines (en relecture anonyme) imposent des règles. On choisira
  la cible ensemble ; je vérifierai sa règle à la source.

## Sources

- https://info.arxiv.org/help/prep.html (métadonnées, résumé de 1 920 caractères au plus)
- https://info.arxiv.org/help/availability.html (horaires de dépôt et d'annonce)
- https://info.arxiv.org/help/endorsement.html (parrainage)
- https://info.arxiv.org/help/license/index.html (licences)
- https://info.arxiv.org/help/moderation/index.html (déclaration de l'usage de l'IA)
- https://info.arxiv.org/help/faq/multilang.html (version anglaise obligatoire)
