#!/usr/bin/env python3
"""
Génère les règles Sigma de MCP-RachiDAR sur les CONSTATS (M9.7).

Depuis M9.7, l'analyste reçoit des constats (analyzer/constats.py) et non plus
des événements bruts : une règle reconnaît un PROBLÈME (champ « probleme ») dans
une CATÉGORIE (« constat » : faiblesse confirmée d'un serveur ; « alerte_client » :
intention malveillante refusée, rattachée au poste). Une seule source pour
toutes les règles : ce fichier. Les anciennes règles sur événements bruts sont
dans l'historique Git (et mesures/m9.7/sigma_avant/ localement).
Usage : python scripts/generer_regles_constats.py   (écrit rules/sigma/*.yml)
"""

import os

RACINE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

# Date de CRÉATION de chaque règle existante (relevée avant la réécriture) ;
# les nouvelles règles portent la date de M9.7.
DATES = {"mcp_surveillance_interrompue.yml": "2026-12-16", "mcp_tentative_evasion.yml": "2026-12-16", "mcp_acces_resultat_non_vu.yml": "2026-12-16",
         "mcp_auth_absente.yml": "2026-09-18", "mcp_confused_deputy.yml": "2026-09-18",
         "mcp_rebinding_dns.yml": "2026-09-18", "mcp_desync_en_tete_corps.yml": "2026-10-24",
         "mcp_connectivite_sortante.yml": "2026-10-27", "mcp_hotes_multiples.yml": "2026-10-28",
         "mcp_externe_utilise.yml": "2026-11-09"}
# Date de DERNIÈRE MODIFICATION quand elle diffère de la réécriture de M9.7.
MODIFIEES = {"mcp_surveillance_interrompue.yml": "2026-12-16", "mcp_tentative_evasion.yml": "2026-12-16", "mcp_acces_resultat_non_vu.yml": "2026-12-16",
             "mcp_tentative_rebinding.yml": "2026-11-12",   # 9B.7 : formulation
             "mcp_tentative_desync.yml": "2026-11-12",
             # 9B.1 : étiquettes CVE de produit retirées des règles génériques.
             "mcp_auth_absente.yml": "2026-11-13", "mcp_confused_deputy.yml": "2026-11-13",
             "mcp_rebinding_dns.yml": "2026-11-13", "mcp_version_vulnerable.yml": "2026-11-13"}

REGLES = [
    # (fichier, id, titre, description, catégorie, problèmes, filtre sévérité, tags, niveau, faux positifs, statut)
    ("mcp_auth_absente.yml", "a1b2c3d4-e5f6-7890-abcd-ef1234567890",
     "Serveur MCP accessible sans authentification (CVE-2025-49596)",
     "Constat : un serveur MCP a servi au moins une requête SANS jeton (succès, ou "
     "erreur produite par sa couche MCP sans barrière d'authentification). Depuis "
     "M9.7, une requête sans jeton REFUSÉE (401/403) ne produit aucun constat : c'est "
     "le début normal du parcours d'autorisation OAuth. Exemple de la classe (pas une "
     "attribution) : CVE-2025-49596 (MCP Inspector).",
     "constat", ["ACCES_SANS_AUTH"], None,
     ["attack.initial-access", "attack.t1190"], "high",
     ["Serveur de développement local volontairement sans authentification"], "experimental"),
    ("mcp_confused_deputy.yml", "c3d4e5f6-a7b8-9012-cdef-123456789012",
     "Outils MCP exposés sans authentification, confused deputy (CVE-2026-49257)",
     "Constat d'accès sans authentification dont la PIRE preuve est un tools/list "
     "(gravité HAUTE) ou un tools/call (CRITIQUE) accepté sans jeton : n'importe "
     "quel client du réseau peut lister ou appeler les outils du serveur. Exemple de "
     "la classe (pas une attribution) : CVE-2026-49257 (mcp-pinot).",
     "constat", ["ACCES_SANS_AUTH"], ["HAUTE", "CRITIQUE"],
     ["attack.privilege-escalation", "attack.t1548"], "critical",
     ["Serveur de démonstration sans données réelles"], "experimental"),
    ("mcp_rebinding_dns.yml", "b2c3d4e5-f6a7-8901-bcde-f12345678901",
     "Rebinding DNS confirmé sur un serveur MCP (CVE-2025-66414)",
     "Constat : le serveur a ACCEPTÉ une requête dont l'en-tête Host ne correspond à "
     "aucun de ses noms légitimes. Les indices HOTES_MULTIPLES du même serveur sont "
     "rattachés à ce constat comme preuves. Exemple de la classe (pas une "
     "attribution) : CVE-2025-66414 (SDK MCP TypeScript).",
     "constat", ["REBINDING_CONFIRME"], None,
     ["attack.initial-access", "attack.t1189"], "high",
     ["Nom interne légitime absent de la politique (noms_dns, domaines_internes)"], "experimental"),
    ("mcp_tentative_rebinding.yml", "7a1e6c4b-2f0d-4c8e-9b51-3d2f8a6e1c07",
     "Tentative de rebinding DNS refusée (poste à vérifier, souvent victime d'une page piégée)",
     "Alerte CLIENT : un poste a envoyé une requête MCP avec un Host usurpé, que le "
     "serveur (ou le proxy) a REFUSÉE. Le serveur est sain. Le poste est à vérifier : "
     "le plus souvent, il est VICTIME d'une page web piégée ouverte dans un navigateur.",
     "alerte_client", ["TENTATIVE_REBINDING"], None,
     ["attack.initial-access", "attack.t1189"], "medium",
     ["Nom interne légitime absent de la politique (noms_dns, domaines_internes)"], "experimental"),
    ("mcp_desync_en_tete_corps.yml", "f84db750-314f-4a09-91d6-2973aac73374",
     "Requête MCP contradictoire acceptée par le serveur (révision 2026-07-28)",
     "Constat : le serveur a TRAITÉ une requête dont les en-têtes Mcp-* contredisent "
     "le corps JSON-RPC ; un serveur conforme la refuse (400, -32020).",
     "constat", ["DESYNC_ACCEPTEE"], None, ["attack.initial-access", "attack.t1190"], "high",
     ["Implémentation serveur non conforme mais sans exposition"], "experimental"),
    ("mcp_tentative_desync.yml", "2c9d0b7e-5a41-4f3c-8e62-9b1a7d4c0f58",
     "Tentative de désynchronisation en-tête / corps refusée (poste à vérifier)",
     "Alerte CLIENT : un poste a envoyé une requête dont les en-têtes Mcp-* "
     "contredisent le corps, refusée par un serveur conforme. Poste à vérifier : "
     "outil ou client défectueux, ou page piégée passée par un rebinding (hors "
     "rebinding, une page ne peut pas envoyer ces en-têtes sans l'accord du serveur).", "alerte_client", ["TENTATIVE_DESYNC"], None,
     ["attack.initial-access", "attack.t1190"], "medium",
     ["Client MCP bogué"], "experimental"),
    ("mcp_outil_interdit.yml", "9e3f1a5c-7b2d-4e6a-8c0f-1d5b9a3e7c24",
     "Outil MCP hors politique exécuté",
     "Constat de gouvernance : un tools/call vers un outil absent de la politique du "
     "serveur a été ACCEPTÉ.", "constat", ["OUTIL_INTERDIT_EXECUTE"], None,
     ["attack.execution", "attack.t1059"], "high",
     ["Outil légitime pas encore déclaré dans la politique"], "experimental"),
    ("mcp_serveur_non_declare.yml", "5b8c2e1d-9f4a-4d7b-a3e6-0c1f7b9d2a85",
     "Serveur MCP absent de la politique (serveur fantôme, OWASP MCP09)",
     "Constat de gouvernance : un serveur MCP a été observé alors qu'il ne figure pas "
     "dans la politique. Gravité HAUTE s'il a servi des requêtes, MOYENNE sinon.",
     "constat", ["SERVEUR_NON_DECLARE"], None, ["attack.persistence", "attack.t1133"], "medium",
     ["Serveur légitime pas encore déclaré"], "experimental"),
    ("mcp_frequence_anormale.yml", "8d4a7f2c-1e5b-4c9d-b6a0-3f8e2d1c7b46",
     "Rafale de requêtes MCP d'un même poste",
     "Alerte CLIENT : un poste dépasse le seuil de requêtes MCP par fenêtre de temps "
     "(seuil calibré ou fixé par la politique).", "alerte_client",
     ["FREQUENCE_ANORMALE"], None, ["attack.collection", "attack.t1119"], "medium",
     ["Agent légitime très actif (baseline à établir)"], "experimental"),
    ("mcp_connectivite_sortante.yml", "3930161b-631a-4f2a-9e40-e4811cfe0ee3",
     "Connectivité sortante non déclarée d'un serveur MCP",
     "Constat : un serveur MCP connu ouvre une connexion sortante vers une destination "
     "absente de la politique (sorties_autorisees). Exfiltration possible ou confused "
     "deputy relayant vers un service non prévu (guide NSA, mai 2026, page 14).",
     "constat", ["SORTIE_NON_DECLAREE"], None,
     ["attack.exfiltration", "attack.t1041"], "high",
     ["Destination légitime non encore déclarée", "Serveur derrière un NAT (IP partagée)"],
     "experimental"),
    ("mcp_externe_utilise.yml", "1fb738ee-ad18-4136-ac5e-46300cd2920c",
     "Poste interne utilisant un serveur MCP public du registre officiel",
     "Alerte CLIENT : un poste se connecte (SNI) à un point d'accès MCP public, ou en "
     "résout le nom (DNS), ou envoie une requête à son chemin MCP (domaine mixte, "
     "journal de proxy). Le nom seul d'un domaine mixte ne donne qu'un inventaire.",
     "alerte_client", ["USAGE_MCP_EXTERNE"], None, ["attack.exfiltration", "attack.t1567"],
     "low", ["Service MCP externe autorisé mais pas encore listé dans la politique"],
     "experimental"),
    ("mcp_tentative_evasion.yml", "0d7b3c52-6f1e-4a88-b9d4-72c5e1f08a36",
     "Échange MCP écrit pour échapper à la surveillance (poste à vérifier)",
     "Alerte CLIENT : jeu de caractères inhabituel, segments TCP contradictoires, données "
     "après une coupure, nom d'outil illisible, lot excessif ou fragments perdus. La "
     "justification dit lequel. Une perturbation du réseau peut produire le même signe.",
     "alerte_client", ["TENTATIVE_EVASION"], None, ["attack.stealth", "attack.t1027"], "medium",
     ["Client ou équipement réseau défectueux"], "experimental"),
    ("mcp_surveillance_interrompue.yml", "5f2a9c81-0e7d-4b46-a3c9-86d1f4b7e290",
     "Période de trafic que la sonde MCP-RachiDAR n'a pas pu analyser",
     "Constat : une fenêtre de capture a été abandonnée (trop de trafic). Surcharge "
     "ordinaire, ou volontaire pour cacher une attaque.",
     "constat", ["SURVEILLANCE_INTERROMPUE"], None, ["attack.impact", "attack.t1499"], "high",
     ["Pic de trafic légitime, sonde sous-dimensionnée"], "experimental"),
    ("mcp_autorisation_partagee.yml", "c1d7e5a2-94b3-4f08-8e6d-2a5b7c90f314",
     "Une même autorisation MCP couvre plusieurs serveurs",
     "Constat : une entrée de la politique sans port, ou reconnue par un nom que le client "
     "écrit, correspond à plusieurs serveurs. Le second hérite de la confiance du premier.",
     "constat", ["AUTORISATION_PARTAGEE"], None, ["attack.stealth", "attack.t1036"], "medium",
     ["Serveur qui a changé d'adresse", "Machine qui héberge volontairement plusieurs serveurs"],
     "experimental"),
    ("mcp_acces_resultat_non_vu.yml", "b4e8d1f7-25a9-4c3b-8f60-19d7a2c4e5b8",
     "Requête MCP sans jeton dont la réponse n'a pas été vue",
     "Constat : un tools/list ou tools/call sans jeton est parti vers le serveur, mais la "
     "réponse manque dans la capture (routage asymétrique, miroir partiel). Angle mort "
     "de la surveillance à corriger, accès peut-être ouvert.",
     "constat", ["ACCES_RESULTAT_NON_VU"], None, ["attack.initial-access", "attack.t1190"], "medium",
     ["Capture commencée ou arrêtée au milieu d'un échange"], "experimental"),
    ("mcp_version_vulnerable.yml", "6e2c9a41-3b7d-4f58-a0c2-9d14e8b6f357",
     "Version annoncée d'un serveur MCP affectée par une vulnérabilité publique",
     "Constat : le nom et la version ANNONCÉS par le serveur identifient sans "
     "ambiguïté un paquet npm ou PyPI du registre MCP, et cette version est affectée "
     "par une fiche OSV (champ cve : CVE de la fiche). Identité déclarative, non "
     "vérifiée par le protocole : confirmer la version installée avant toute action.",
     "constat", ["VERSION_VULNERABLE_CONNUE"], None,
     ["attack.initial-access", "attack.t1190"], "high",
     ["Version annoncée différente de la version installée (mesuré en M9.6)",
      "Nom annoncé identique à celui d'un autre produit"], "experimental"),
    ("mcp_hotes_multiples.yml", "44fb49e9-ea9a-40a6-a3fa-6184ec6957d2",
     "Serveur MCP vu sous plusieurs identités d'hôte (DÉPRÉCIÉE, M9.7)",
     "Règle DÉPRÉCIÉE : depuis M9.7, l'indice HOTES_MULTIPLES est une PREUVE rattachée "
     "au constat de rebinding (ou à la tentative) du même serveur. Seul, il reste une "
     "entrée d'inventaire (IDENTITES_HOTE_MULTIPLES), que cette règle signale à titre "
     "informatif.", "inventaire", ["IDENTITES_HOTE_MULTIPLES"], None,
     ["attack.initial-access", "attack.t1189"], "informational",
     ["Serveur réellement joint sous plusieurs noms légitimes"], "deprecated"),
]


def ecrire(fichier, ident, titre, desc, cat, problemes, sev, tags, niveau, fp, statut):
    lignes = [f"title: {titre}", f"id: {ident}", f"status: {statut}", "description: >"]
    mots, ligne = desc.split(), "    "
    for m in mots:
        if len(ligne) + len(m) > 82:
            lignes.append(ligne.rstrip())
            ligne = "    "
        ligne += m + " "
    lignes.append(ligne.rstrip())
    # Adresse du dépôt lue dans « git remote » (git@github.com:AGRO-Rachidi/MCP-RachiDAR.git).
    lignes += ["references:", "    - https://github.com/AGRO-Rachidi/MCP-RachiDAR/blob/main/docs/SEVERITE.md",
               "author: AGRO-Rachidi (MCP-RachiDAR)",
               f"date: {DATES.get(fichier, '2026-11-13' if fichier == 'mcp_version_vulnerable.yml' else '2026-11-10')}",
               f"modified: {MODIFIEES.get(fichier, '2026-11-10')}", "tags:",
               "    # Correspondance ATT&CK détaillée : voir docs/MITRE_MAPPING.md."]
    lignes += [f"    - {t}" for t in tags]
    lignes += ["logsource:", "    product: mcp-rachidar", "    category: mcp-constat",
               "detection:", "    selection:", "        source: mcp-rachidar",
               f"        categorie: {cat}"]
    if len(problemes) == 1:
        lignes.append(f"        probleme: {problemes[0]}")
    else:
        lignes.append("        probleme:")
        lignes += [f"            - {p}" for p in problemes]
    if sev:
        lignes += ["    gravite:", "        severite:"] + [f"            - {s}" for s in sev]
        lignes.append("    condition: selection and gravite")
    else:
        lignes.append("    condition: selection")
    lignes += ["fields:", "    - derniere", "    - cible", "    - severite", "    - libelle",
               "    - appelants", "    - outils_appeles", "    - nb_evenements", "    - justification",
               "falsepositives:"] + [f"    - {f}" for f in fp] + [f"level: {niveau}", ""]
    with open(os.path.join(RACINE, "rules", "sigma", fichier), "w", encoding="utf-8") as f:
        f.write("\n".join(lignes))


if __name__ == "__main__":
    for r in REGLES:
        ecrire(*r)
    print(f"{len(REGLES)} règles écrites (mcp_tls_observe.yml, observation TLS, inchangée)")
