#!/usr/bin/env python3
"""
MCP-SENTINEL — Validation quantitative de la détection.

Réponse directe à l'autocritique : « Sur une capture de 30 paquets… »
sans analyse de faux positifs. Ce script évalue le détecteur sur le corpus
étiqueté (tests/corpus.py), mêlant trafic malveillant et trafic bénin
piégeux, et calcule une matrice de confusion PAR CLASSE d'alerte ainsi que
les métriques standard précision / rappel / F1 et le taux de faux positifs.

La granularité est l'alerte (couple cas × classe), ce qui est la bonne
unité pour un détecteur multi-étiquettes : chaque requête peut légitimement
déclencher plusieurs classes, ou aucune.

  VP (vrai positif)  : classe attendue ET levée
  FP (faux positif)  : classe levée mais NON attendue   <- le risque SOC
  FN (faux négatif)  : classe attendue mais NON levée   <- la faille ratée
  VN (vrai négatif)  : classe ni attendue ni levée

Usage :
  python3 tests/validation_detection.py            # rapport texte
  python3 tests/validation_detection.py --json out.json
"""

import os
import sys
import json
import argparse

# Rendre importables analyzer/ et tests/ quel que soit le cwd
RACINE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(RACINE, "analyzer"))
sys.path.insert(0, os.path.join(RACINE, "tests"))

import mcp_fingerprint_v3 as m          # noqa: E402
from corpus import CORPUS                # noqa: E402

CLASSES = ["AUTH_ABSENTE", "REBINDING_DNS", "INVENTAIRE_OUTILS_EXPOSE"]


def types_detectes(payload, ip_dst):
    """Rejoue EXACTEMENT le pipeline de production sur une requête brute."""
    requete = m.parser_requete_http(payload)
    if not requete:
        return set()
    rpc = m.extraire_json_rpc(requete["corps"])
    if not rpc or rpc.get("method") not in m.MCP_METHODS:
        return set()
    evaluation = m.evaluer_requete(requete["en_tetes"], rpc["method"], ip_dst)
    return set(evaluation["types_alertes"])


def evaluer_corpus():
    # Compteurs globaux et par classe
    par_classe = {c: {"VP": 0, "FP": 0, "FN": 0, "VN": 0} for c in CLASSES}
    details = []

    for ident, payload, ip_dst, attendus in CORPUS:
        obtenus = types_detectes(payload, ip_dst)
        for c in CLASSES:
            a = c in attendus
            o = c in obtenus
            if a and o:
                par_classe[c]["VP"] += 1
            elif o and not a:
                par_classe[c]["FP"] += 1
            elif a and not o:
                par_classe[c]["FN"] += 1
            else:
                par_classe[c]["VN"] += 1
        details.append({
            "cas": ident,
            "attendus": sorted(attendus),
            "obtenus": sorted(obtenus),
            "correct": attendus == obtenus,
        })

    return par_classe, details


def metriques(cpt):
    vp, fp, fn, vn = cpt["VP"], cpt["FP"], cpt["FN"], cpt["VN"]
    precision = vp / (vp + fp) if (vp + fp) else 1.0
    rappel = vp / (vp + fn) if (vp + fn) else 1.0
    f1 = (2 * precision * rappel / (precision + rappel)
          if (precision + rappel) else 0.0)
    taux_fp = fp / (fp + vn) if (fp + vn) else 0.0
    return {"precision": precision, "rappel": rappel, "f1": f1,
            "taux_faux_positifs": taux_fp,
            "VP": vp, "FP": fp, "FN": fn, "VN": vn}


def agreger(par_classe):
    total = {"VP": 0, "FP": 0, "FN": 0, "VN": 0}
    for c in CLASSES:
        for k in total:
            total[k] += par_classe[c][k]
    return total


def rapport_texte(par_classe, details):
    lignes = []
    lignes.append("=" * 70)
    lignes.append("MCP-SENTINEL - Validation FONCTIONNELLE de la detection")
    lignes.append("(corpus interne fabrique et etiquete par nous, "
                  "pas une evaluation de performance)")
    lignes.append(f"Corpus : {len(CORPUS)} requêtes étiquetées "
                  f"({sum(1 for *_ , a in CORPUS if a)} malveillantes, "
                  f"{sum(1 for *_ , a in CORPUS if not a)} bénignes)")
    lignes.append("=" * 70)
    lignes.append("")
    lignes.append(f"{'Classe':<28}{'Préc.':>8}{'Rappel':>8}"
                  f"{'F1':>8}{'TauxFP':>9}")
    lignes.append("-" * 70)
    for c in CLASSES:
        mt = metriques(par_classe[c])
        lignes.append(f"{c:<28}{mt['precision']:>8.2f}{mt['rappel']:>8.2f}"
                      f"{mt['f1']:>8.2f}{mt['taux_faux_positifs']:>9.2f}")
    glob = metriques(agreger(par_classe))
    lignes.append("-" * 70)
    lignes.append(f"{'GLOBAL (micro-moyenne)':<28}{glob['precision']:>8.2f}"
                  f"{glob['rappel']:>8.2f}{glob['f1']:>8.2f}"
                  f"{glob['taux_faux_positifs']:>9.2f}")
    lignes.append("")
    lignes.append(f"VP={glob['VP']}  FP={glob['FP']}  "
                  f"FN={glob['FN']}  VN={glob['VN']}")
    lignes.append("")
    erreurs = [d for d in details if not d["correct"]]
    if erreurs:
        lignes.append(f"⚠️  {len(erreurs)} cas divergents :")
        for d in erreurs:
            lignes.append(f"  - {d['cas']} : attendu {d['attendus']}, "
                          f"obtenu {d['obtenus']}")
    else:
        lignes.append("✅ Aucun écart : tous les cas classés correctement "
                      "(0 faux positif, 0 faux négatif sur le corpus).")
    lignes.append("=" * 70)
    return "\n".join(lignes)


def main():
    ap = argparse.ArgumentParser(description="Validation quantitative "
                                             "MCP-SENTINEL")
    ap.add_argument("--json", default=None,
                    help="Écrit aussi les métriques au format JSON")
    args = ap.parse_args()

    par_classe, details = evaluer_corpus()
    print(rapport_texte(par_classe, details))

    if args.json:
        sortie = {
            "corpus_taille": len(CORPUS),
            "par_classe": {c: metriques(par_classe[c]) for c in CLASSES},
            "global": metriques(agreger(par_classe)),
            "details": details,
        }
        with open(args.json, "w", encoding="utf-8") as f:
            json.dump(sortie, f, indent=2, ensure_ascii=False)
        print(f"\n[métriques JSON écrites dans : {args.json}]")


if __name__ == "__main__":
    main()
