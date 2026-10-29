# Architecture et voies de déploiement

Ce document explique COMMENT MCP-SENTINEL est construit et, surtout, POURQUOI il
a deux sondes qui lisent la même chose de deux manières. Il complète
`docs/ANATOMIE.md` (qui explique le projet couche par couche pour un débutant) :
ici, on vise l'argument d'ingénierie et de déploiement.

## Le principe : une seule définition des règles, deux chemins d'entrée

```
      Trafic réseau (HTTP + JSON-RPC MCP)
         |                         |
   capture PCAP               journaux Zeek (http.log enrichi
   (enquête, hors-ligne)       par le paquet zeek-mcp-sentinel)
         |                         |
   analyzer/mcp_fingerprint   analyzer/zeek_parser
         \                         /
          \   MÊMES règles        /   <- analyzer/mcp_common.py (source unique)
           \  + politique        /         analyzer/politique.py
            v                   v
                 alertes JSON Lines (même schéma)
```

La logique de détection (empreinte MCP, désynchronisation en-tête/corps,
version, résultat et sévérité, gouvernance) vit à UN seul endroit,
`analyzer/mcp_common.py`. Les deux sondes ne font que lui FOURNIR une requête
reconstruite, chacune depuis sa source. Conséquence vérifiée (M5.1) : sur les
mêmes captures, les deux sondes produisent le même ensemble d'alertes. Ce que
l'on teste est donc exactement ce qui tourne, quel que soit le chemin d'entrée.

## Deux sondes, deux usages

### Sonde PCAP (`analyzer/mcp_fingerprint.py`) : la RECHERCHE et l'enquête

- Lit un fichier de capture, en flux (sans tout charger en mémoire), avec
  réassemblage TCP. Elle voit le CONTENU complet : en-têtes, corps JSON-RPC,
  noms d'outils, versions.
- Usage : analyse hors-ligne, enquête a posteriori sur une capture, étude, et
  c'est l'implémentation de référence qui définit le comportement attendu.
- Prix : plus lente (Python, analyse riche), et elle garde un état par flux et
  par serveur pour toute l'analyse (voir docs/PERFORMANCES.md).

### Sonde Zeek (`analyzer/zeek_parser.py` + paquet `zeek-mcp-sentinel/`) : le DÉPLOIEMENT

- Zeek (C++) observe le réseau en continu et écrit des journaux ; notre paquet
  ajoute à `http.log` le strict nécessaire à la détection MCP (présence d'un
  en-tête d'authentification, en-têtes Mcp-*, méthode et nom d'outil lus dans
  les premiers 4 Ko du corps, versions). `zeek_parser.py` lit ces journaux et
  applique les mêmes règles.
- Usage : surveillance CONTINUE dans un SOC, là où Zeek est souvent déjà
  déployé ; sortie Sigma -> Lucene pour Wazuh.
- Prix d'une conception prudente : minimisation des données. Le paquet ne
  journalise JAMAIS la valeur d'un en-tête d'authentification (seulement sa
  présence), ni les arguments d'outils, ni le corps au-delà de la borne. Donc
  certaines comparaisons fines du PCAP ne sont pas disponibles côté Zeek
  (par exemple Mcp-Name contre corps ; voir la table de couverture dans
  docs/DESYNC.md et docs/ZEEK.md).

## Pourquoi les deux, et pas une seule

- Un SOC ne peut pas rejouer tout son trafic dans un analyseur Python en
  continu : trop lent et trop gourmand. Zeek, lui, tient le débit réseau.
- Mais Zeek seul, par minimisation, ne voit pas tout : pour une enquête
  approfondie sur une capture ciblée, la sonde PCAP apporte le contenu complet.
- Les deux partagent la même source de règles : on développe et on valide une
  fois (sur PCAP, riche), on déploie en continu (sur Zeek), sans divergence de
  comportement. C'est l'argument central de déploiement.

## Débit et ressources (M5.6)

Les mesures de débit (paquets/s et Mb/s) et de mémoire des deux sondes, sur
captures amplifiées de tailles croissantes et sur un matériel décrit, sont dans
`docs/PERFORMANCES.md`. Lecture courte pour le déploiement :

- La sonde PCAP tient un débit modeste (quelques Mb/s sur ce matériel ancien) :
  suffisant pour de l'enquête sur captures, pas pour la dorsale d'un grand
  réseau. Sa mémoire croît avec le nombre de flux et de serveurs distincts, pas
  avec le volume brut.
- Zeek est plusieurs fois plus rapide et à mémoire quasi constante : c'est la
  voie pour la surveillance continue. La comparaison n'est pas à armes égales
  (la sonde PCAP produit directement alertes et graphe), mais le partage des
  règles garantit le même verdict.
- Borne basse : sur du vrai trafic, une grande partie des paquets n'est pas du
  HTTP vers un endpoint MCP et est écartée tôt ; les débits mesurés sur des
  captures saturées de MCP sont donc pessimistes.

## Chaîne de restitution

Les alertes (schéma commun) alimentent :
- les règles Sigma (`rules/sigma/`), converties en Lucene pour Wazuh
  (`rules/wazuh/`) : l'alerte arrive dans le SIEM du SOC ;
- le graphe Neo4j (`analyzer/neo4j_peupler.py`) : inventaire des serveurs,
  agents, outils et de leur durée de vie ;
- le tableau de bord Flask (`dashboard/app.py`), avec échappement HTML de toute
  donnée venue du trafic.

## Ce qui reste hors de portée (par conception)

- Trafic chiffré (TLS) sans point de déchiffrement : ni en-têtes ni corps
  visibles ; seules les métadonnées TLS le sont.
- Attribution derrière un NAT : l'origine réelle d'une sortie peut être perdue.
- Zeek ne lit pas tout le corps (minimisation) : les analyses qui exigent le
  corps complet restent du ressort de la sonde PCAP.
