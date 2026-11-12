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


def test_decision_marquage_suit_le_principe():
    # M9.7 : un 401 ne marque jamais le serveur vulnérable ; un 404 non plus.
    import neo4j_peupler as n
    base = {"serveur_ip": "172.20.10.41", "serveur_port": 6400, "methode": "tools/list"}
    assert n.decision_marquage({**base, "type": "AUTH_ABSENTE", "resultat": "ACCEPTE",
                                "code_http": 200}) == "marquer"
    assert n.decision_marquage({**base, "type": "AUTH_ABSENTE", "resultat": "REFUS_AUTH",
                                "code_http": 401}) == "protege"
    assert n.decision_marquage({**base, "type": "AUTH_ABSENTE", "resultat": "ERREUR",
                                "code_http": 404}) is None
    assert n.decision_marquage({**base, "type": "REBINDING_DNS", "resultat": "ERREUR",
                                "code_http": 421}) is None


def test_proprietes_constat_aplaties():
    import json
    import constats as k
    import neo4j_peupler as n
    c = k.construire([{"type": "AUTH_ABSENTE", "resultat": "ACCEPTE", "methode": "tools/list",
                       "code_http": 200, "serveur_ip": "172.20.10.41", "serveur_port": 6400,
                       "client_ip": "172.20.30.9", "timestamp": "2026-11-10T10:00:00+00:00"}])[0]
    p = n.proprietes_constat(c)
    assert all(not isinstance(v, dict) for v in p.values())
    assert json.loads(p["evenements_bruts"]) == {"AUTH_ABSENTE": 1}
