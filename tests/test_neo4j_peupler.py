#!/usr/bin/env python3
"""
Garde-fou d'IMPORT pour analyzer/neo4j_peupler.py.

Pourquoi : un dict de module (TRAITEMENTS_ALERTE) référençait une fonction
définie plus bas dans le fichier, ce qui levait NameError AU CHARGEMENT du
module (bug M6.5). Aucun test ne l'importait, donc le bug est passé inaperçu.
Ce test importe le module et vérifie la table des traitements, sans Neo4j :
il échouerait si une entrée référençait de nouveau un nom non encore défini.
"""

import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.dirname(__file__)), "analyzer"))


def test_import_et_table_traitements():
    import neo4j_peupler as n
    # Toutes les alertes de gouvernance/sécurité ont un traitement, chacun
    # appelable (lambda ou fonction) : l'import ne doit lever aucune NameError.
    assert "CONNECTIVITE_SORTANTE_NON_DECLAREE" in n.TRAITEMENTS_ALERTE
    for typ, fn in n.TRAITEMENTS_ALERTE.items():
        assert callable(fn), f"traitement non appelable pour {typ}"
    # La fonction référencée par lambda existe bien au niveau module.
    assert callable(n.traiter_connectivite_sortante)
