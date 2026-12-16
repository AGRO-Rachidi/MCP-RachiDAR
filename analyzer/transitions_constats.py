#!/usr/bin/env python3
"""
MCP-RachiDAR, 9B.3 : des CONSTATS (états) aux ÉVÉNEMENTS pour un SIEM.

Problème (objection 21) : un constat est un ÉTAT (« ce serveur répond sans
jeton »), alors qu'un SIEM comme Wazuh lit des ÉVÉNEMENTS ajoutés en fin de
fichier. Le pipeline réécrivait tout le fichier des constats à chaque passage :
Wazuh pouvait tout relire (doublons) ou manquer des lignes après la troncature.

Ici, on compare les constats du passage à l'ÉTAT mémorisé du passage précédent,
et on n'écrit, EN AJOUT SEUL, que les transitions :
  CREATION : constat (ou alerte client) jamais vu, ou rouvert par une NOUVELLE
             preuve après sa clôture ;
  HAUSSE   : sa sévérité monte (ex. HAUTE -> CRITIQUE : un outil a été APPELÉ) ;
  CLOTURE  : plus aucune nouvelle preuve depuis le délai de clôture (24 h par
             défaut), ou constat disparu des données.
L'inventaire (INFO) n'est pas envoyé au SIEM : ce n'est pas une alerte.
Les preuves détaillées restent dans le fichier des constats et les événements
bruts ; l'événement SIEM porte le résumé (pas d'arguments d'outils, jamais).

Usage :
  python analyzer/transitions_constats.py CONSTATS.jsonl --etat ETAT.json \\
      --sortie EVENEMENTS.log [--maintenant ISO] [--delai-cloture SECONDES]
"""

import argparse
import json
import os
import sys
from datetime import datetime, timezone

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from constats import RANG                          # noqa: E402
from mcp_common import ecrire_jsonl                # noqa: E402

DELAI_CLOTURE_DEFAUT = 24 * 3600
CHAMPS = ("id", "categorie", "probleme", "libelle", "severite", "rattachement", "cible",
          "serveurs", "appelants", "outils_appeles", "outils_listes", "nb_evenements",
          "premiere", "derniere", "justification", "identite", "cve")


def _epoch(iso):
    try:
        return datetime.fromisoformat(str(iso).replace("Z", "+00:00")).timestamp()
    except (TypeError, ValueError):
        return None


def _evenement(c, transition, maintenant, **extra):
    e = {"timestamp": maintenant, "source": "mcp-rachidar", "type_evenement": "constat",
         "transition": transition}
    e.update({k: c.get(k) for k in CHAMPS})
    e.update(extra)
    return e


def _par_identifiant_stable(constats):
    """Un seul constat par (problème, cible), même si le serveur a changé d'identité.

    Pentest L11 : l'identité d'un serveur est ce qu'il DÉCLARE ; une réponse forgée suffisait
    à changer l'identifiant, donc à clore dans le SIEM un constat toujours vrai. On garde le
    plus grave, avec les bornes de temps et le nombre de preuves de l'ensemble."""
    groupes, sortie = {}, []
    for c in constats:
        cle = c.get("id_stable") or c["id"]
        g = groupes.get(cle)
        if g is None:
            groupes[cle] = g = {**c, "id": cle}
            sortie.append(g)
            continue
        dates = lambda k: [str(x[k]) for x in (g, c) if x.get(k)]
        fusion = {"premiere": min(dates("premiere"), default=None),
                  "derniere": max(dates("derniere"), default=None),
                  "nb_evenements": (g.get("nb_evenements") or 0) + (c.get("nb_evenements") or 0)}
        if RANG.get(c["severite"], 0) > RANG.get(g["severite"], 0):
            g.update({**c, "id": cle})
        g.update(fusion)
    return sortie


def transitions(constats, etat, maintenant, delai_cloture=DELAI_CLOTURE_DEFAUT, cloture_disparu=True):
    """(événements à émettre, nouvel état). Fonction PURE : ni fichier ni horloge.

    etat : {id: {"severite", "derniere", "ouvert", "derniere_a_la_cloture", ...}}."""
    etat = {k: dict(v) for k, v in (etat or {}).items()}
    evenements = []
    t_maintenant = _epoch(maintenant)
    vus = set()
    for c in _par_identifiant_stable(constats):
        if c.get("categorie") == "inventaire":
            continue
        cid = c["id"]
        vus.add(cid)
        e = etat.get(cid)
        if e is None or (not e["ouvert"]
                         and str(c.get("derniere")) > str(e.get("derniere_a_la_cloture"))):
            evenements.append(_evenement(c, "CREATION", maintenant))
            etat[cid] = {"ouvert": True}
        elif e["ouvert"] and RANG.get(c["severite"], 0) > RANG.get(e["severite"], 0):
            evenements.append(_evenement(c, "HAUSSE", maintenant, severite_precedente=e["severite"]))
        if not etat[cid]["ouvert"]:
            continue                       # clos, sans nouvelle preuve : rien
        etat[cid].update(severite=c["severite"], derniere=c.get("derniere"),
                         resume={k: c.get(k) for k in CHAMPS})
        t_derniere = _epoch(c.get("derniere"))
        if t_maintenant is not None and t_derniere is not None \
                and t_maintenant - t_derniere > delai_cloture:
            evenements.append(_evenement(c, "CLOTURE", maintenant, motif="inactif"))
            etat[cid].update(ouvert=False, derniere_a_la_cloture=c.get("derniere"))
    # cloture_disparu=False : les constats viennent d'une AUTRE source (analyse d'un autre
    # fichier) ; un constat absent n'a pas été regardé, il n'a pas « disparu » (rapport humain H5).
    for cid, e in etat.items():
        if cloture_disparu and e["ouvert"] and cid not in vus:
            evenements.append(_evenement(e.get("resume", {"id": cid}), "CLOTURE", maintenant,
                                         motif="disparu"))
            e.update(ouvert=False, derniere_a_la_cloture=e.get("derniere"))
    return evenements, etat


def main():
    ap = argparse.ArgumentParser(description="Constats -> événements SIEM (9B.3)")
    ap.add_argument("constats", help="constats JSONL (analyzer/constats.py -o)")
    ap.add_argument("--etat", required=True, help="état JSON entre deux passages")
    ap.add_argument("--sortie", required=True, help="journal d'événements (ajout seul)")
    ap.add_argument("--maintenant", help="heure ISO (défaut : horloge, en UTC)")
    ap.add_argument("--delai-cloture", type=float, default=DELAI_CLOTURE_DEFAUT)
    ap.add_argument("--sans-cloture-disparu", action="store_true",
                    help="ne pas clore les constats absents (la source des constats a changé)")
    a = ap.parse_args()
    with open(a.constats, encoding="utf-8") as f:
        constats = [json.loads(l) for l in f if l.strip()]
    try:
        with open(a.etat, encoding="utf-8") as f:
            etat = json.load(f)
    except (OSError, ValueError):
        etat = {}
    maintenant = a.maintenant or datetime.now(timezone.utc).isoformat()
    evts, etat = transitions(constats, etat, maintenant, a.delai_cloture,
                              cloture_disparu=not a.sans_cloture_disparu)
    for e in evts:
        ecrire_jsonl(e, a.sortie)        # AJOUT seul : jamais de réécriture
    tmp = a.etat + ".tmp"
    # L18 : cet état contient des adresses et des noms d'outils ; lisible par son propriétaire.
    with open(os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600), "w",
              encoding="utf-8") as f:
        json.dump(etat, f, ensure_ascii=False)
    os.replace(tmp, a.etat)              # état écrit de façon atomique
    print(f"[9B.3] {len(evts)} événement(s) émis -> {a.sortie}")


if __name__ == "__main__":
    main()
