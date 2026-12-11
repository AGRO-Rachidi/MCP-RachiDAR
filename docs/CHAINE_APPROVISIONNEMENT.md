# Chaîne d'approvisionnement (M10.5)

Pour l'administrateur qui installe MCP-RachiDAR et pour qui le maintient. Grille :
`scripts/audit_chaine.py` ; garde-fou : `tests/test_chaine_appro.py` ; preuves :
`docs/chaine_m10/`.

## Idée

Trois questions, posées à chaque poussée par la CI :
1. **Sait-on exactement ce qu'on installe ?** Versions figées, dépendances
   transitives comprises, inventaire SBOM.
2. **Peut-on nous glisser un paquet modifié ?** Empreintes SHA-256 exigées à
   l'installation ; actions GitHub et images Docker figées par empreinte, pas par
   étiquette (une étiquette peut être déplacée vers autre chose, une empreinte non).
3. **Installe-t-on une faille connue sans le savoir ?** pip-audit (avis PyPI et OSV),
   et un registre écrit des failles acceptées, chacune justifiée et datée.

## Fichiers

| Fichier | Rôle |
|---|---|
| `requirements.txt` | dépendances de l'OUTIL seul (source du verrou) |
| `requirements-dev.txt` | tests, fuzzing, Sigma, audit (inclut l'outil) |
| `requirements-recherche.txt` | NumPy et scikit-learn de l'étude M9.4 |
| `requirements.lock` | verrou de l'outil : toutes les versions, empreintes SHA-256 |
| `requirements-ci.lock` | verrou de la CI : outil, développement et recherche |
| `sbom/mcp-rachidar-outil.cdx.json` | SBOM CycloneDX 1.6 de l'outil (17 composants au 2026-12-01) |
| `chaine_appro/vulnerabilites_acceptees.yml` | registre des failles acceptées |

## Installer

```
python3 -m venv .venv && . .venv/bin/activate
pip install --require-hashes -r requirements.lock        # l'outil seul
pip install --require-hashes -r requirements-ci.lock     # ou : outil et tests
```

## Mettre à jour une dépendance

1. Modifier la version dans `requirements*.txt`.
2. Régénérer les verrous (Python 3.12, comme la CI) :
   `pip-compile --strip-extras --generate-hashes --allow-unsafe -o requirements.lock requirements.txt`
   puis celui de la CI, CONTRAINT par les versions de l'outil (la CI teste ce que
   l'utilisateur installe) :
   `grep -E '^[A-Za-z0-9].*==' requirements.lock | sed 's/ *\\$//' > outil.txt`
   `pip-compile --strip-extras --allow-unsafe --no-header -c outil.txt -o versions.txt requirements-dev.txt requirements-recherche.txt`
   `python scripts/ajouter_empreintes.py versions.txt requirements-ci.lock`
   (empreintes lues dans l'API JSON de PyPI : `--generate-hashes` échouait sur un réseau
   lent. Contrôle du 2026-12-08 : sur le verrou de l'outil, les deux méthodes donnent
   des empreintes identiques pour 17 paquets sur 17.)
3. Régénérer le SBOM :
   `cyclonedx-py requirements requirements.lock --of JSON --output-reproducible -o sbom/mcp-rachidar-outil.cdx.json`
4. `pytest -q` (le test de la chaîne vérifie que SBOM et verrou concordent) et
   `pip-audit --disable-pip --require-hashes -r requirements.lock`.

## Scores A et B

Grille de 10 critères, la même pour les deux mesures. A : commit e75d7b3 ; B : arbre de
M10.5 (2026-12-08). Preuves : `docs/chaine_m10/`.

| Critère | A | B |
|---|---|---|
| Dépendances directes figées | non | oui |
| Outils de développement séparés | non | oui |
| Verrou complet (transitives) | non | oui |
| Empreinte sur chaque paquet | non | oui (105 entrées, deux verrous) |
| SBOM conforme au verrou | non | oui (17 composants) |
| CI : installation par empreintes | non | oui |
| CI : audit des vulnérabilités | non | oui |
| Actions GitHub figées par commit | non | oui |
| Images de l'outil figées par empreinte | non | oui |
| Aucune vulnérabilité connue non acceptée | non (4 uniques) | oui (2 uniques, acceptées et datées ; 0 dans l'outil) |
| **Total** | **0/10** | **10/10** |

La grille a été écrite par nous, avant les corrections, à partir de ce que nous
voulions corriger : 10/10 dit que ces dix points sont faits, pas que la chaîne est sûre.

## Vulnérabilités relevées (score A, 2026-12-01)

Résolution des dépendances du commit e75d7b3, puis pip-audit 2.10.1 ; avis vérifiés
dans OSV le 2026-12-01. pip-audit affiche 8 lignes : chaque avis y figure deux fois ;
on compte 4 vulnérabilités UNIQUES dans 3 paquets.

| Paquet | Avis | Atteinte par notre code ? | Décision |
|---|---|---|---|
| Flask 3.1.0 | CVE-2026-27205 (« Vary: Cookie » oublié quand la session est testée par `in`) | **OUI** : `dashboard/securite.py` teste `"utilisateur" not in session` | Flask 3.1.3 |
| Flask 3.1.0 | CVE-2025-47278 (clé de repli utilisée pour signer) | non : `SECRET_KEY_FALLBACKS` non utilisé | corrigée par Flask 3.1.3 |
| scikit-learn 1.4.2 | CVE-2024-5206 (`TfidfVectorizer`) | non : composant inutilisé ; recherche seulement | acceptée (reproductibilité de M9.4), réexamen 2027-03-01 |
| diskcache 5.6.3 | CVE-2025-69872 (pickle du cache) | non : outil de développement (via sigma-cli) ; exige l'écriture dans le cache | acceptée (aucun correctif publié), réexamen 2027-03-01 |

Note sur CVE-2024-5206 : le texte de l'avis dit « jusqu'à 1.4.1.post1 inclus »,
mais ses plages de versions désignent toute version avant 1.5.0 ; nous retenons la
lecture la plus prudente (1.4.2 touchée).

Dépendances de l'OUTIL après correction : **0 vulnérabilité connue sur 17 paquets**
(pip-audit, 2026-12-01 à 10:37 UTC).

## Limites

- pip-audit ne connaît que les failles PUBLIÉES dans les bases PyPI et OSV ; il ne
  voit ni une faille inconnue ni un paquet malveillant publié sans avis.
- Les empreintes prouvent qu'on installe le fichier PUBLIÉ, pas que ce fichier est
  sain : un paquet compromis à la source garde une empreinte valide.
- Verrous générés pour Python 3.12 sur Linux ; un autre interpréteur peut demander
  une régénération.
- Les images Docker des CIBLES du labo et des bancs de mesure sont figées par
  étiquette seulement (hors périmètre : elles ne sont pas déployées chez un
  utilisateur) ; celles de l'outil (Neo4j, Zeek) le sont par empreinte.
- L'environnement de développement local (Anaconda) n'est pas installé depuis le
  verrou : il exécutait Flask 3.0.3 (touché par CVE-2026-27205). Seule la CI, qui
  installe depuis le verrou, fait foi.
