#!/usr/bin/env python3
"""
MCP-SENTINEL, 9B.2 : fenêtre GLISSANTE entre les fragments de la démo en direct.

Problème (objection 20) : en direct, chaque fragment de 5 s du http.log de Zeek
était analysé SEUL. Les règles qui raisonnent sur plusieurs requêtes
(FREQUENCE_ANORMALE : N requêtes en 10 s ; HOTES_MULTIPLES) ne voyaient qu'un
fragment : une rafale coupée par une frontière pouvait passer sous le seuil.

Correction : chaque fragment est analysé AVEC les lignes déjà lues des W
dernières secondes (recouvrement, W = 60 s par défaut, six fois la fenêtre de
fréquence), puis un registre des alertes déjà émises empêche de recopier deux
fois la même (défaut de M6.7.1 corrigé en M9.7 : ne pas le réintroduire).

Deux commandes, appelées par scripts/lib_demo_pipeline.sh :
  decouper HTTP_LOG ETAT FRAGMENT [W]   écrit le fragment (recouvrement + nouvelles
                                         lignes) ; code 1 s'il n'y a rien de nouveau
  filtrer  ALERTES_FRAGMENT ETAT SORTIE ajoute à SORTIE les alertes jamais émises
L'état (position de lecture, horodatages récents, alertes émises) est un petit
fichier JSON ; la mémoire reste bornée (lignes des W dernières secondes, clés
d'alertes des 24 dernières heures).
"""

import json
import os
import sys
from datetime import datetime, timezone

FENETRE_DEFAUT = 60.0
GARDE_CLES_S = 24 * 3600


def _etat(chemin):
    try:
        with open(chemin, encoding="utf-8") as f:
            return json.load(f)
    except (OSError, ValueError):
        return {"lu": 0, "recents": [], "emises": {}}


def _ecrire_etat(chemin, etat):
    tmp = chemin + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(etat, f)
    os.replace(tmp, chemin)            # écriture atomique : un état jamais à moitié écrit


def _ts(ligne):
    """Horodatage d'une ligne JSON de Zeek (secondes), None si illisible."""
    try:
        return float(json.loads(ligne).get("ts"))
    except (ValueError, TypeError, AttributeError):
        return None


def decouper(http_log, chemin_etat, fragment, fenetre=FENETRE_DEFAUT):
    etat = _etat(chemin_etat)
    with open(http_log, encoding="utf-8") as f:
        lignes = f.readlines()
    if len(lignes) < etat["lu"]:       # rotation ou troncature : on repart du début
        etat.update(lu=0, recents=[])
    nouvelles = lignes[etat["lu"]:]
    if not nouvelles:
        return 1
    # Recouvrement : lignes déjà lues dont l'heure est dans la fenêtre W qui
    # précède la PLUS RÉCENTE des nouvelles lignes.
    ts_nouv = [t for t in (_ts(l) for l in nouvelles) if t is not None]
    limite = (max(ts_nouv) if ts_nouv else 0) - fenetre
    recents = [(t, l) for t, l in etat["recents"] if t >= limite]
    with open(fragment, "w", encoding="utf-8") as f:
        f.writelines(l for _t, l in recents)
        f.writelines(nouvelles)
    etat["lu"] = len(lignes)
    etat["recents"] = recents + [(t, l) for t, l in ((_ts(l), l) for l in nouvelles)
                                 if t is not None and t >= limite]
    _ecrire_etat(chemin_etat, etat)
    return 0


def _cle(a):
    """Identité d'une alerte : même règle, même requête (uid Zeek), même
    serveur, même poste, même instant. Recalculée sur le recouvrement, une
    alerte déjà émise a la MÊME clé et n'est pas recopiée."""
    return "|".join(str(a.get(k)) for k in ("type", "uid_zeek", "serveur_ip", "serveur_port",
                                             "client_ip", "client_port", "timestamp", "methode"))


def filtrer(alertes_fragment, chemin_etat, sortie):
    etat = _etat(chemin_etat)
    maintenant = datetime.now(timezone.utc).timestamp()
    emises = {k: t for k, t in etat["emises"].items() if t >= maintenant - GARDE_CLES_S}
    nouvelles = []
    if os.path.exists(alertes_fragment):
        with open(alertes_fragment, encoding="utf-8") as f:
            for ligne in f:
                if not ligne.strip():
                    continue
                k = _cle(json.loads(ligne))
                if k not in emises:
                    emises[k] = maintenant
                    nouvelles.append(ligne if ligne.endswith("\n") else ligne + "\n")
    with open(sortie, "a", encoding="utf-8") as f:
        f.writelines(nouvelles)
    etat["emises"] = emises
    _ecrire_etat(chemin_etat, etat)
    return len(nouvelles)


if __name__ == "__main__":
    if len(sys.argv) >= 4 and sys.argv[1] == "decouper":
        w = float(sys.argv[5]) if len(sys.argv) > 5 else FENETRE_DEFAUT
        sys.exit(decouper(sys.argv[2], sys.argv[3], sys.argv[4], w))
    if len(sys.argv) == 5 and sys.argv[1] == "filtrer":
        print(filtrer(sys.argv[2], sys.argv[3], sys.argv[4]))
        sys.exit(0)
    print(__doc__, file=sys.stderr)
    sys.exit(2)
