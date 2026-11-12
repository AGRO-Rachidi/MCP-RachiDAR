"""Cohérence entre les règles Sigma et la couche de constats (M9.7) : chaque
règle vise un problème qui EXISTE, dans la bonne catégorie ; tout constat et
toute alerte client sont couverts par au moins une règle."""

import glob
import os

import yaml

import constats as k

RACINE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def regles():
    for f in sorted(glob.glob(os.path.join(RACINE, "rules", "sigma", "*.yml"))):
        r = yaml.safe_load(open(f, encoding="utf-8"))
        if r["logsource"].get("category") == "mcp-constat":
            sel = r["detection"]["selection"]
            p = sel["probleme"]
            yield os.path.basename(f), sel["categorie"], p if isinstance(p, list) else [p]


def test_chaque_regle_vise_un_probleme_existant():
    for nom, cat, problemes in regles():
        for p in problemes:
            assert p in k.PROBLEMES, (nom, p)
            assert k.PROBLEMES[p][0] == cat, (nom, p, cat)


def test_chaque_constat_et_alerte_client_a_une_regle():
    couverts = {p for _, _, ps in regles() for p in ps}
    a_couvrir = {p for p, (cat, *_) in k.PROBLEMES.items() if cat in ("constat", "alerte_client")}
    # Exception assumée et écrite : VERSION_OBSOLETE_ACCEPTEE et
    # TENTATIVE_OUTIL_INTERDIT restent visibles dans le tableau de bord, sans règle
    # Sigma dédiée (gravité MOYENNE/BASSE, hygiène de configuration).
    assert a_couvrir - couverts == {"VERSION_OBSOLETE_ACCEPTEE", "TENTATIVE_OUTIL_INTERDIT"}
