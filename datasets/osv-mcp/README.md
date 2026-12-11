# Extrait OSV limité aux serveurs MCP du registre (9B.1)

Fichier : `extrait.json.gz` (gzip reproductible, empreinte dans `SHA256SUMS`),
construit par `scripts/construire_extrait_osv.py` ; reconstruit à l'identique,
octet pour octet (vérifié le 2026-11-13).

## Contenu

- 366 fiches de vulnérabilité OSV qui touchent un paquet npm ou PyPI publié comme
  serveur MCP dans le registre officiel (20 858 paquets) : 326 avec un alias CVE,
  23 retirées par leur source (ignorées par la détection).
- Pour chaque fiche : identifiant, alias, résumé, dates, sévérité déclarée, plages et
  versions affectées DU paquet concerné, source et licence (lues dans la fiche).
- Correspondance « nom de serveur du registre -> paquets », pour identifier un produit
  à partir du nom ANNONCÉ par un serveur.

## Provenance

- Exports officiels OSV (Open Source Vulnerabilities) :
  `https://osv-vulnerabilities.storage.googleapis.com/npm/all.zip` (publié le
  2026-11-12 à 21:48:11 GMT, téléchargé le 2026-11-12, 220 624 487 octets,
  SHA-256 `5f5e137018657ea483e524410babb4ab0919801dec28d386c407675b09806b75`) et
  `.../PyPI/all.zip` (publié le 2026-11-12 à 21:48:08 GMT, 37 806 251 octets,
  SHA-256 `138ef7afec9a2c9e2f196a3add02aa5ee8dd041ffff87b95308c14d015fab97e`).
  Les archives ne sont pas versionnées (`donnees_tierces/`, `scripts/telecharger_osv.sh`).
- Registre MCP officiel, pages brutes du 2026-11-09 (CC0), voir `datasets/registre-mcp/`.

## Licences et attribution (vérifiées le 2026-11-12, https://google.github.io/osv.dev/data/)

Les fiches gardent leur licence d'origine :

- **GitHub Advisory Database** (227 fiches) : CC-BY 4.0. Source :
  https://github.com/github/advisory-database
- **PyPI Advisory Database** (129 fiches) : CC-BY 4.0. Source :
  https://github.com/pypa/advisory-database
- **OpenSSF Malicious Packages** (10 fiches, paquets malveillants) : Apache 2.0.
  Source : https://github.com/ossf/malicious-packages

Données agrégées par OSV (https://osv.dev). Extrait réduit et transformé par
MCP-RachiDAR (champs gardés ci-dessus) ; aucune garantie d'exhaustivité.

## Limites

- L'identité d'un serveur est DÉCLARATIVE : une version annoncée peut être fausse
  (mesuré : 2 serveurs tiers sur 8 en M9.6).
- Instantané daté : une vulnérabilité publiée après le 2026-11-12 n'y est pas.
- Comparaison des versions PyPI sans liste explicite : approchée (signalée dans le
  constat).
