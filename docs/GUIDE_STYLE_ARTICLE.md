# Guide de style de l'article (2026-12-10)

Tiré de la lecture de 11 introductions d'articles de sécurité reconnus et de deux études
publiées sur les marques de la prose générée par IA. Il s'applique à TOUTES les sections.

## Sources

Introductions lues (en entier ou en partie) : LZR (USENIX Security 2021), Hopper (USENIX
Security 2021), Lateral phishing (USENIX Security 2019), T-Reqs (ACM CCS 2021), HDHunter
(USENIX Security 2025), « Beyond the Horizon » (pare-feux mal configurés, S&P 2025 déduit
du nom de fichier, non confirmé), Web Cache Deception Escalates (USENIX Security 2022),
ALPACA (USENIX Security 2021), NDSS 2020 (protocoles de middlebox derrière le NAT),
Whisper (CCS 2021) et HyperVision (NDSS 2023) comme contre-exemples.
Prose d'IA : Kobak et al., Science Advances 2025 (arXiv:2406.07016) ; Liang et al.,
ICML 2024 (arXiv:2403.07183) ; guide communautaire « Signs of AI writing » (Wikipédia,
non relu par des pairs).

## À faire

1. Ouvrir par un fait simple et vérifiable (fonctionnement ou enjeu), avec citation ; aucune
   CVE dans les deux premières phrases.
2. Un exemple concret introduit par « For example, », avec son mécanisme en une phrase.
3. Attribuer chaque chiffre dans la phrase qui le donne (« Zhou et al. measured… ») et
   donner le dénominateur ; garder la précision de la source.
4. Énoncer le manque avec sa cause : ce que les travaux existants ne peuvent pas faire, et
   pourquoi.
5. « we » à partir du deuxième paragraphe, avec des verbes concrets (present, build,
   measure, evaluate, find).
6. Compter les défis, puis répondre à chacun dans l'ordre.
7. Contributions : 3 à 5 puces, chacune commence par un verbe, porte un chiffre et renvoie
   à une section.
8. Intertitres en gras (« Availability. », « Ethics. ») pour la disponibilité et l'éthique.
9. Réserves précises (« in our lab traffic », « we did not measure X »).
10. Phrases de longueur variée : environ 20 à 28 mots en moyenne, moins de 40.
11. Orthographe américaine dans tout l'article (organization, behavior, analyze).

## À éviter

- Mots marqueurs : delve, underscore, showcase, crucial, pivotal, intricate, meticulous,
  comprehensive, notably, additionally, landscape, robust, seamless, leverage, testament,
  commendable, insights.
- « serves as » ou « stands as » au lieu de « is » ; fin de phrase en « , highlighting… ».
- « not just X but Y » pour l'effet ; listes de trois pour le rythme.
- Formules choc (« Each X is a new Y ») ; phrases de résumé sans fait nouveau.
- Plus d'un deux-points ou d'un point-virgule par phrase ; enchaînements de deux-points.
- Pourcentages non attribués ; affirmations « first », « novel », « widespread » sans preuve.
- Paragraphe « The rest of this paper is organized as follows » (inutile).
- Tirets cadratins (règle du projet) ; italique d'insistance.

## Liste de contrôle, phrase par phrase

1. La phrase contient-elle un fait vérifiable ? Sinon, la couper ou la fusionner.
2. Contient-elle un mot marqueur de la liste ?
3. « serves as » là où « is » suffit ? Fin en « , highlighting / underscoring » ?
4. Un « not only… but » ou une liste de trois pour le rythme ?
5. Plus d'un deux-points ou point-virgule ? Plus de 40 mots ?
6. Chaque chiffre a-t-il sa source, son dénominateur, son cadre ?
7. Une CVE est-elle donnée avec son composant et son mécanisme, pas en identifiant nu ?
8. « first » ou « novel » : appuyé par une preuve ou « to our knowledge » ?
9. La réserve dit-elle précisément ce qui n'a pas été mesuré ?
10. « we » actif à partir du deuxième paragraphe ?
11. Trois phrases de suite de même forme ?
12. Lue à voix haute, sonne-t-elle comme un communiqué de presse ? La réécrire simplement.
