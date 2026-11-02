# Objections restantes (M7.7)

Écrit dans la posture d'un relecteur hostile de conférence de sécurité (IEEE S&P,
USENIX Security). But : lister ce qu'un relecteur reprocherait ENCORE, sans se
donner le beau rôle. Chaque objection est classée : TRAITABLE MAINTENANT,
TRAITABLE PLUS TARD (travail identifié), ou LIMITE DÉFINITIVE de l'approche.
Classées par gravité décroissante pour une publication.

## 1. Tout repose sur du trafic en clair ; le vrai MCP sera souvent en TLS
LIMITE DÉFINITIVE (de l'approche passive sans déchiffrement). Sans point de
terminaison ou de déchiffrement TLS, la sonde ne voit ni en-têtes ni corps, donc
aucune des règles de contenu ne s'applique. Un déploiement réel de MCP en HTTPS
rend l'outil muet sur le contenu. On l'assume (docs/MODELE_DE_MENACE.md), mais un
relecteur dira à juste titre que cela borne fortement la portée pratique. Ce qui
reste visible en TLS (adresses, ports, volumes, SNI) n'est pas exploité ici.

## 2. Validation fonctionnelle, pas statistique
TRAITABLE PLUS TARD. Le corpus est petit (48 flux étiquetés) et choisi par nous.
Il n'y a ni taux de faux positifs/négatifs sur un grand jeu, ni courbe ROC, ni
intervalle de confiance. Les « 48/48 » disent que la logique est correcte sur
CES cas, pas qu'elle généralise statistiquement. Il faudrait un corpus de
plusieurs ordres de grandeur plus grand, idéalement de terrain, pour une vraie
mesure de performance.

## 3. Hypothèse de placement forte
LIMITE DÉFINITIVE (pour une sonde réseau). L'outil ne voit que le trafic miroité
vers lui. Un serveur MCP en transport local (stdio, socket Unix, loopback), ou
sur un segment non observé, échappe à toute sonde réseau. Beaucoup d'usages MCP
réels sont justement en stdio local (client et serveur sur la même machine) :
pour ceux-là, l'approche réseau est structurellement aveugle.

## 4. Le trafic 2026-07-28 n'a pas de vrai client
TRAITABLE PLUS TARD. Aucun SDK publié ne négocie encore la révision 2026-07-28
(constat M5.5) ; les scénarios de cette révision sont donc forgés par nous. La
détection de cette révision n'est pas validée contre un vrai client, faute de
vrai client existant. À refaire quand un SDK conforme sortira.

## 5. Généralisation des règles à des implémentations inconnues
TRAITABLE PLUS TARD. Les règles sont tirées d'une poignée de CVE et de produits
connus. Une implémentation MCP légitime qui s'authentifierait par un en-tête non
standard (que la règle AUTH_ABSENTE ne reconnaît pas) produirait un FAUX positif ;
un serveur qui exposerait son inventaire par un mécanisme non prévu produirait un
faux négatif. On n'a pas de preuve de robustesse sur la diversité réelle des
serveurs MCP du monde.

## 6. L'expérience d'éphémérité est une simulation
TRAITABLE PLUS TARD. M7.3 modélise les deux paradigmes de collecte ; il ne mesure
pas de vrais serveurs éphémères réseau. Le résultat (le passif continu domine le
scan actif périodique) est une conséquence du modèle, ancrée sur un seul chiffre
de terrain (41,6 % sous 3 jours, arXiv:2608.00150) et une distribution que nous
choisissons. Une démonstration sur de vrais serveurs à durée de vie contrôlée
renforcerait l'argument.

## 7. Le test à l'aveugle a été rédigé par une IA du même type que le développeur
TRAITABLE PLUS TARD (déjà divulgué). L'indépendance est procédurale, pas humaine
(docs/EVALUATION.md partie 1). Un relecteur voudra un jeu rédigé et étiqueté par
un humain tiers, idéalement à l'aveugle du code. C'est du travail futur assumé,
pas une correction cosmétique.

## 8. La sonde Zeek reste évadable par déformation applicative
TRAITABLE PLUS TARD (côté paquet). unicode-method et dup-method-key évadent la
sonde Zeek (comparaison littérale du nom de méthode), big-body l'évade (fenêtre
de corps). On s'appuie sur l'UNION avec la sonde PCAP pour couvrir ces cas
(M7.4), mais si un déploiement n'utilise QUE Zeek (le cas du continu à grande
échelle), ces évasions passent. Durcir le paquet Zeek (décodage `\u`,
déduplication de clés, fenêtre plus large) reste à faire.

## 9. L'argument « union des deux sondes » suppose les deux déployées
TRAITABLE MAINTENANT (clarification). La couverture complète des évasions (M7.4)
vient de l'union PCAP + Zeek. Or le déploiement continu réaliste, c'est Zeek seul
(la sonde PCAP est pour l'enquête hors-ligne). Il faut être clair : en continu,
on a les angles morts de Zeek ; la sonde PCAP les comble lors d'une enquête
ciblée, pas en temps réel. À énoncer explicitement dans l'article.

## 10. REBINDING_DNS dépend de la complétude de la politique
LIMITE (inhérente à l'approche par politique). Sans politique, tout nom DNS
interne légitime déclenche REBINDING_DNS (vu en M7.1). La valeur de l'outil
dépend donc de la qualité de la politique déclarée ; une politique incomplète
produit du bruit, une politique trop laxiste masque des attaques. On déplace une
partie du problème vers la configuration.

## 11. Pas de comparaison aux outils commerciaux
TRAITABLE PLUS TARD. La comparaison (M7.2) se limite à Suricata/ET Open, Zeek nu
et un scanner open source. On ne se compare pas aux solutions commerciales de
sécurité des agents/MCP qui émergent. Un relecteur voudra savoir ce que l'outil
apporte FACE à elles, pas seulement face à des briques génériques.

## 12. Les choix de sévérité ne sont pas validés empiriquement
TRAITABLE PLUS TARD. La table de sévérité (docs/SEVERITE.md) et des choix comme
« INCONNU vaut la gravité pleine » sont des jugements d'ingénierie, pas le
résultat d'une étude auprès d'analystes SOC. Leur pertinence opérationnelle
(réduction réelle de la charge d'alerte, priorisation utile) n'est pas mesurée.

## 13. Un seul matériel, ancien, pour le débit
TRAITABLE PLUS TARD. Les débits (docs/PERFORMANCES.md) sont des bornes basses sur
un i5 de 2014, machine partagée, variabilité d'environ 30 %. Ils ne garantissent
pas la tenue sur un lien d'entreprise chargé ; il faudrait un banc dédié et des
liens 10/40 Gb/s pour une affirmation de passage à l'échelle.

## Synthèse pour l'article

Les objections les plus lourdes (1, 3) sont des LIMITES DÉFINITIVES de toute
sonde réseau passive en clair : elles doivent être énoncées en tête, pas
enterrées. Les objections 2, 5, 6, 7, 11, 12, 13 sont du travail futur HONNÊTE,
pas des défauts cachés. Les objections 8 et 9 nuancent l'argument de robustesse
et doivent être dites telles quelles. Aucune de ces objections n'est traitée par
un artifice de rédaction : elles vivent noir sur blanc dans les documents cités.
