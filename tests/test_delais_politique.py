"""
Décision 4 du superviseur (validation de la 9-bis) : la fenêtre glissante (9B.2)
et le délai de clôture d'un constat (9B.3) sont CONFIGURABLES dans la politique ;
défauts : 60 s et 24 h (choix à valider par des analystes, M13.7).
"""

import os

from politique import Politique

RACINE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def test_defauts_sans_section_delais():
    p = Politique({})
    assert p.fenetre_glissante == 60.0 and p.delai_cloture == 86400.0


def test_valeurs_personnalisees():
    p = Politique({"delais": {"fenetre_glissante_secondes": 30, "cloture_constat_secondes": 3600}})
    assert p.fenetre_glissante == 30.0 and p.delai_cloture == 3600.0


def test_politiques_du_depot_declarent_les_delais():
    for f in ("mcp_autorises.yml", "exemple_entreprise.yml"):
        p = Politique.charger(os.path.join(RACINE, "policy", f))
        assert p.fenetre_glissante == 60.0 and p.delai_cloture == 86400.0
