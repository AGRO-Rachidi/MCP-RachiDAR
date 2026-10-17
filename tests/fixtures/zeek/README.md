# Fixtures Zeek

Deux journaux `http.log` Zeek représentatifs du trafic de démonstration :

- `http.json.log` : format JSON (équivaut à `LogAscii::use_json=T`), 5 requêtes.
- `http.tsv.log` : format TSV classique avec en-têtes `#fields` / `#types`,
  version réduite incluant le cas de rebinding.

Honnêteté sur l'origine : ces deux fichiers sont **forgés à la main**. Ils ne
sont PAS produits par une exécution réelle de Zeek. Raison : le PCAP de
démonstration est lui-même forgé (paquets sans poignée de main TCP complète),
et Zeek ne reconstruirait pas de flux HTTP exploitable à partir de ce PCAP.

Pour produire de VRAIS journaux Zeek, il faut une capture issue des conteneurs
cibles réels (poignée de main TCP complète), puis Zeek sur cette capture. Cette
étape nécessite de télécharger une image Docker Zeek et de lancer les
conteneurs, ce qui est soumis à l'accord explicite du superviseur (voir
docs/ZEEK.md). Commande type une fois l'accord donné :

```bash
docker run --rm -v "$PWD:/data" -w /data zeek/zeek:<version-figée> \
    zeek -C -r capture-reelle.pcap LogAscii::use_json=T
# puis conserver conn.log et http.log ici (tests/fixtures/zeek/)
```
