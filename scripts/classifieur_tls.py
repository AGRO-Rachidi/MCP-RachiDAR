#!/usr/bin/env python3
"""
Classifieur INTERPRÉTABLE de flux TLS : « MCP chiffré probable ? » (M9.4).

Rôle : indice de PRIORISATION pour la sonde active (M9.1), JAMAIS une
détection certaine. Choix faits AVANT de voir les résultats :
  - variables de FORME seulement, lues dans conn.log de Zeek : durée, octets et
    paquets dans chaque sens, rapports. Ni adresse, ni port, ni version TLS :
    ils trahiraient le laboratoire plutôt que le protocole ;
  - arbre de décision de profondeur 3 au plus (règles lisibles), classes
    rééquilibrées ;
  - apprentissage : sessions MCP graine 1 + capture CTU-Normal-32 ;
    test : sessions MCP graine 2 + capture CTU-Normal-23 (autre jour, autres
    machines). Rien du jeu de test ne sert à l'apprentissage ;
  - référence : l'heuristique « flux long >= 30 s » de la sonde active ;
  - contrôle de biais (ajouté APRÈS le premier résultat, et dit comme tel) :
    l'outil « echo » du générateur renvoie ce qu'il reçoit ; un troisième jeu
    de test appelle un AUTRE outil (lire_capteur, réponse courte) pour voir si
    l'arbre a appris cette symétrie plutôt que MCP. L'arbre n'est PAS réappris.
Les résultats sont publiés tels quels, même mauvais.
Usage : python scripts/classifieur_tls.py <dossier m9.4>
"""

import json
import os
import sys

import numpy as np
from sklearn.metrics import confusion_matrix, precision_score, recall_score
from sklearn.tree import DecisionTreeClassifier, export_text

VARIABLES = ["duree_s", "octets_client", "octets_serveur", "paquets_client",
             "paquets_serveur", "rapport_serveur_client", "octets_par_paquet_client",
             "octets_par_paquet_serveur"]
ETATS_COMPLETS = {"SF", "S1", "RSTO", "RSTR", "S2", "S3"}


def flux_tls(conn_log):
    """Flux TLS établis d'un conn.log JSON (une ligne par flux)."""
    out = []
    with open(conn_log, encoding="utf-8") as f:
        for ligne in f:
            if not ligne.startswith("{"):
                continue
            e = json.loads(ligne)
            if "ssl" not in str(e.get("service") or "") or e.get("conn_state") not in ETATS_COMPLETS:
                continue
            ob, rb = e.get("orig_bytes") or 0, e.get("resp_bytes") or 0
            op_, rp = e.get("orig_pkts") or 0, e.get("resp_pkts") or 0
            out.append([float(e.get("duration") or 0), ob, rb, op_, rp,
                        (rb + 1) / (ob + 1), ob / max(op_, 1), rb / max(rp, 1)])
    return np.array(out, dtype=float).reshape(-1, len(VARIABLES))


def duree_capture_h(conn_log):
    ts = []
    with open(conn_log, encoding="utf-8") as f:
        for ligne in f:
            if ligne.startswith("{"):
                ts.append(json.loads(ligne)["ts"])
    return (max(ts) - min(ts)) / 3600 if ts else 0


def mesures(y, p):
    m = confusion_matrix(y, p, labels=[1, 0])
    return {"precision": precision_score(y, p, zero_division=0),
            "rappel": recall_score(y, p, zero_division=0),
            "vp": int(m[0, 0]), "fn": int(m[0, 1]), "fp": int(m[1, 0]), "vn": int(m[1, 1])}


def ligne_tableau(nom, r, heures_neg):
    return (f"| {nom} | {r['precision']:.3f} | {r['rappel']:.3f} | {r['vp']} | {r['fn']} | "
            f"{r['fp']} | {r['vn']} | {r['fp'] / heures_neg:.1f} |")


def main():
    d = sys.argv[1] if len(sys.argv) > 1 else "mesures/m9.4"
    jeux = {}
    for nom, pos, neg in (("apprentissage", "appr", "ctu32"), ("test", "test", "ctu23"),
                          ("test, autre outil", "test_capteur", "ctu23")):
        xp = flux_tls(os.path.join(d, pos, "zeek", "conn.log"))
        xn = flux_tls(os.path.join(d, neg, "conn.log"))
        jeux[nom] = (np.vstack([xp, xn]), np.r_[np.ones(len(xp)), np.zeros(len(xn))],
                     len(xp), len(xn), duree_capture_h(os.path.join(d, neg, "conn.log")))
    xa, ya, *_ = jeux["apprentissage"]
    arbre = DecisionTreeClassifier(max_depth=3, class_weight="balanced", random_state=0)
    arbre.fit(xa, ya)

    print("## Données\n")
    print("| Jeu | Flux MCP chiffrés (labo, générés par nous) | Flux TLS tiers (CTU) | Durée de la capture tierce |")
    print("|---|---|---|---|")
    for nom, (_x, _y, npos, nneg, h) in jeux.items():
        source = "CTU-Normal-32" if nom == "apprentissage" else "CTU-Normal-23"
        graine = {"apprentissage": "graine 1, echo", "test": "graine 2, echo",
                  "test, autre outil": "graine 3, lire_capteur"}[nom]
        print(f"| {nom} | {npos} ({graine}) | {nneg} ({source}) | {h:.2f} h |")
    print("\n## Règles apprises (arbre de profondeur 3)\n")
    print("```\n" + export_text(arbre, feature_names=VARIABLES, decimals=1) + "```")
    print("\n## Résultats\n")
    print("| Méthode, jeu | Précision | Rappel | VP | FN | FP | VN | Fausses alertes par heure de trafic tiers |")
    print("|---|---|---|---|---|---|---|---|")
    for nom, (x, y, _np, _nn, h) in jeux.items():
        print(ligne_tableau(f"arbre, {nom}", mesures(y, arbre.predict(x)), h))
        long_ = (x[:, 0] >= 30).astype(float)
        print(ligne_tableau(f"référence « flux >= 30 s », {nom}", mesures(y, long_), h))
    imp = sorted(zip(arbre.feature_importances_, VARIABLES), reverse=True)
    print("\nImportance des variables (arbre) : "
          + ", ".join(f"{v} {i:.2f}" for i, v in imp if i > 0) + ".")


if __name__ == "__main__":
    main()
