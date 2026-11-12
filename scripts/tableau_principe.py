#!/usr/bin/env python3
"""Tableau du PRINCIPE (M9.7), GÉNÉRÉ depuis analyzer/constats.classer : pour
chaque type d'événement brut et chaque résultat de la requête, ce qu'il devient
(constat serveur, alerte client, inventaire) et sa gravité. Généré, jamais
recopié à la main : il ne peut pas diverger du code.
Usage : python scripts/tableau_principe.py > (à coller dans docs/SEVERITE.md)"""
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "analyzer"))
import constats as k    # noqa: E402

CAS = [("ACCEPTE", 200, "succès 2xx"), ("REFUS_AUTH", 401, "401/403"),
       ("ERREUR", 421, "421 Host refusé"), ("ERREUR", 400, "400 contenu refusé"),
       ("ERREUR", 404, "404/405/5xx"), ("ERREUR", 200, "erreur JSON-RPC en 2xx"),
       ("INCONNU", None, "réponse non vue")]
TYPES = ["AUTH_ABSENTE", "INVENTAIRE_OUTILS_EXPOSE", "REBINDING_DNS", "DESYNC_EN_TETE_CORPS",
         "OUTIL_NON_AUTORISE", "SERVEUR_NON_DECLARE", "VERSION_PROTOCOLE_OBSOLETE",
         "FREQUENCE_ANORMALE", "HOTES_MULTIPLES", "CONNECTIVITE_SORTANTE_NON_DECLAREE",
         "MCP_EXTERNE_UTILISE", "MCP_EXTERNE_INVENTAIRE"]
NOM = {"constat": "**constat SERVEUR**", "alerte_client": "**alerte CLIENT**", "inventaire": "inventaire"}

print("| Événement brut | " + " | ".join(c[2] for c in CAS) + " |")
print("|---|" + "---|" * len(CAS))
for t in TYPES:
    cases = []
    for r, code, _ in CAS:
        v = k.classer({"type": t, "resultat": r, "code_http": code, "methode": "tools/list",
                       "severite": "BASSE"})
        if v is None:
            cases.append("rien")
            continue
        sev = v[1] or "selon preuve"
        cases.append(f"{NOM[k.PROBLEMES[v[0]][0]]} {v[0]} ({sev})")
    print(f"| {t} | " + " | ".join(cases) + " |")
