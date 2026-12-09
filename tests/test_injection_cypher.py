"""
M10.2 : injection Cypher. Toute donnée venue du trafic doit passer en PARAMÈTRE,
jamais dans le texte d'une requête Neo4j. Chaque fonction de peuplement reçoit un
événement dont TOUTES les chaînes sont piégées ; une fausse transaction relève le
texte des requêtes : la charge ne doit jamais y apparaître.
"""

import os
import re
import sys

RACINE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(RACINE, "analyzer"))
import constats as cst                 # noqa: E402
import neo4j_peupler as np             # noqa: E402

PIEGE = "x'}) MATCH (n) DETACH DELETE n //\"]"


class FausseTx:
    def __init__(self):
        self.requetes = []

    def run(self, requete, **params):
        self.requetes.append((requete, params))

        class R:
            def single(self):
                return None

            def __iter__(self):
                return iter([])
        return R()


def evenement_piege(nom):
    """Événement complet dont chaque valeur texte est la charge piégée."""
    return {"evenement": nom, "type": nom, "timestamp": "2026-11-13T10:00:00+00:00",
            "serveur_ip": PIEGE, "serveur_port": 6300, "client_ip": PIEGE, "client_port": 40001,
            "outil": PIEGE, "description": PIEGE, "agent": PIEGE, "agent_version": PIEGE,
            "poste": PIEGE, "poste_ip": PIEGE, "transport": PIEGE, "paquet": PIEGE,
            "commande": PIEGE, "client": PIEGE, "chemin": PIEGE, "portee": PIEGE,
            "methode": PIEGE, "detail": PIEGE, "host_declare": PIEGE, "destination_ip": PIEGE,
            "fenetre": PIEGE, "nom": PIEGE, "sources": [PIEGE], "hotes": [PIEGE],
            "versions_protocole": [PIEGE], "epoques": [PIEGE], "cle": PIEGE,
            "premiere_observation": "2026-11-13T10:00:00+00:00",
            "derniere_observation": "2026-11-13T10:00:00+00:00", "nb_requetes": 1,
            "agent_id": PIEGE, "agent_nom": PIEGE, "noms": [PIEGE], "confiance": PIEGE,
            "corrobore": True, "nb_familles": 1, "exposition": PIEGE, "authentification": PIEGE}


def test_aucune_donnee_dans_le_texte_des_requetes():
    traitements = {**np.TRAITEMENTS_ALERTE, **np.TRAITEMENTS_GRAPHE}
    essayes = 0
    for nom, fonction in traitements.items():
        tx = FausseTx()
        try:
            fonction(tx, evenement_piege(nom))
        except (KeyError, TypeError, ValueError):
            continue          # champ attendu absent de l'événement générique : non concluant ici
        essayes += 1
        for requete, _params in tx.requetes:
            assert "DETACH DELETE" not in requete, f"{nom} : charge dans le texte de la requête"
    assert essayes == len(traitements), f"{len(traitements) - essayes} fonction(s) non exercée(s)"


def test_constat_piege_passe_en_parametres():
    c = cst.construire([{"type": "AUTH_ABSENTE", "resultat": "ACCEPTE", "methode": "tools/list",
                         "code_http": 200, "serveur_ip": "172.20.10.41", "serveur_port": 6400,
                         "client_ip": PIEGE, "client_port": 1, "timestamp": "2026-11-13T10:00:00"}],
                       base_vuln=None)
    tx = FausseTx()
    for k in c:
        np.traiter_constat(tx, k)
    assert tx.requetes and all("DETACH DELETE" not in r for r, _p in tx.requetes)


def test_aucun_texte_de_requete_fabrique_par_f_string():
    """Garde-fou statique : aucun .run(f"...") dans le code qui parle à Neo4j."""
    for f in ("analyzer/neo4j_peupler.py", "dashboard/app.py", "analyzer/fusion.py"):
        source = open(os.path.join(RACINE, f), encoding="utf-8").read()
        assert not re.search(r"\.run\(\s*f[\"']", source), f
