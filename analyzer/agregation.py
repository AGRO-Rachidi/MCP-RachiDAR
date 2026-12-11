#!/usr/bin/env python3
"""
MCP-SENTINEL : AGRÉGATION des alertes (M6.7.2).

Pourquoi : sur du trafic réel, une même faiblesse sur un même serveur lève la
même alerte des centaines de fois (une par requête). Pour l'analyste, ce qui
compte est : QUEL serveur, QUEL type, COMBIEN de fois, DEPUIS QUAND et JUSQU'À
QUAND. On regroupe donc les alertes par (serveur, type, fenêtre de temps) avec
un compteur, une première et une dernière occurrence. Le DÉTAIL par requête
reste dans le journal d'alertes (consultable) : l'agrégation est une COUCHE DE
PRÉSENTATION, elle ne change RIEN à la détection (qui reste gelée).

La fenêtre est CONFIGURABLE (secondes). Deux alertes du même (serveur, type)
tombant dans la même tranche [k*fenetre, (k+1)*fenetre[ sont regroupées.
"""

from datetime import datetime, timezone

# Ordre de sévérité, pour retenir la plus grave d'un groupe.
_RANG = {"CRITIQUE": 4, "HAUTE": 3, "MOYENNE": 2, "BASSE": 1, "": 0}

FENETRE_DEFAUT = 60  # secondes


def _epoch(ts):
    """Secondes epoch depuis un horodatage ISO 8601, ou None si illisible."""
    if not ts:
        return None
    try:
        return datetime.fromisoformat(ts).timestamp()
    except (ValueError, TypeError):
        return None


def agreger(alertes, fenetre_s=FENETRE_DEFAUT):
    """Regroupe des alertes (dicts) par (serveur_ip, serveur_port, type, tranche
    de temps). Renvoie une liste de dicts, triés par dernière occurrence
    décroissante, chacun :
      type, cve, severite (la plus grave du groupe), serveur_ip, serveur_port,
      compte, premiere_occurrence, derniere_occurrence (ISO), fenetre_s,
      exemple (une alerte brute du groupe, pour le détail).
    Les alertes sans serveur ou sans horodatage lisible forment chacune leur
    propre groupe (compte 1), pour ne rien perdre.
    """
    groupes = {}
    for a in alertes:
        ip = a.get("serveur_ip", "")
        port = a.get("serveur_port", "")
        typ = a.get("type", "")
        e = _epoch(a.get("timestamp"))
        tranche = int(e // fenetre_s) if e is not None else None
        cle = (ip, port, typ, tranche if tranche is not None else id(a))
        g = groupes.get(cle)
        if g is None:
            groupes[cle] = {
                "type": typ, "cve": a.get("cve"),
                "severite": a.get("severite", ""),
                "serveur_ip": ip, "serveur_port": port,
                "compte": 1,
                "premiere_occurrence": a.get("timestamp"),
                "derniere_occurrence": a.get("timestamp"),
                "_e_min": e, "_e_max": e,
                "fenetre_s": fenetre_s,
                "exemple": a,
            }
        else:
            g["compte"] += 1
            if _RANG.get(a.get("severite", ""), 0) > _RANG.get(g["severite"], 0):
                g["severite"] = a.get("severite", "")
            if e is not None and (g["_e_min"] is None or e < g["_e_min"]):
                g["_e_min"] = e; g["premiere_occurrence"] = a.get("timestamp")
            if e is not None and (g["_e_max"] is None or e > g["_e_max"]):
                g["_e_max"] = e; g["derniere_occurrence"] = a.get("timestamp")

    sortie = []
    for g in groupes.values():
        g.pop("_e_min", None); g.pop("_e_max", None)
        sortie.append(g)
    sortie.sort(key=lambda g: g.get("derniere_occurrence") or "", reverse=True)
    return sortie


def agreger_constats(evenements, graphe=(), fenetre_s=FENETRE_DEFAUT):
    """M9.7 : l'agrégation présente des CONSTATS, plus des événements bruts.
    Les événements sont répartis par tranche de temps [k*fenetre, (k+1)*fenetre[,
    puis chaque tranche est transformée en constats (constats.construire) :
    on voit, fenêtre par fenêtre, quels problèmes existaient et sur quelle
    cible. L'inventaire (INFO) est laissé de côté : ce n'est pas une alerte.
    Les événements sans horodatage lisible forment une tranche à part."""
    import constats as cst
    tranches = {}
    for e in evenements:
        if not isinstance(e, dict):
            continue
        t = _epoch(e.get("timestamp"))
        tranches.setdefault(int(t // fenetre_s) if t is not None else None, []).append(e)
    sortie = []
    for k, evs in tranches.items():
        for c in cst.construire(evs, graphe):
            if c["categorie"] == "inventaire":
                continue
            c.pop("preuves", None)
            c["fenetre_s"] = fenetre_s
            c["tranche_debut"] = (datetime.fromtimestamp(k * fenetre_s, tz=timezone.utc).isoformat()
                                  if k is not None else None)
            sortie.append(c)
    sortie.sort(key=lambda c: str(c.get("derniere") or ""), reverse=True)
    return sortie
