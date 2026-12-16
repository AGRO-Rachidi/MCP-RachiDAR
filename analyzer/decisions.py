"""MCP-RachiDAR : décisions humaines sur les constats (rapport humain, H25).

Deux boutons : « C'est normal chez nous » et « C'est réglé ». Ce sont les plus dangereux de
l'interface : la fatigue aidant, ils fabriquent une liste blanche permanente. D'où ces règles :

  - une décision porte sur UN constat précis (un problème, une cible), jamais sur une machine
    entière ; elle tombe si le constat s'aggrave, si un nouvel outil y est appelé ou si un
    autre logiciel répond à la même adresse ;
  - motif obligatoire, et un responsable différent de la personne qui clique ;
  - elle expire : 30 jours par défaut, 90 au plus ;
  - HAUTE et CRITIQUE : une seconde personne (administrateur) doit valider ;
  - quelques problèmes ne peuvent jamais être déclarés « normaux » ;
  - « réglé » n'efface rien : une preuve plus récente rouvre le constat ;
  - plus de 5 décisions en 10 minutes : pause.

Elles changent ce que le tableau de bord MET EN AVANT, jamais la détection, ni les journaux,
ni ce qui part vers le SIEM. Le fichier (policy/decisions.json) est propre à chaque
installation et n'est pas versionné. Limite : qui peut écrire ce fichier à la main contourne
ces règles, comme il pourrait modifier l'outil lui-même.
"""

import json
import os
import secrets
import threading
from datetime import datetime, timedelta, timezone

MOTIFS = {
    "projet_connu": "Projet connu et voulu",
    "faux_positif": "L'outil se trompe",
    "risque_accepte": "Risque compris et accepté",
    "autre": "Autre raison (à préciser)",
}
RANG = {"INFO": 0, "BASSE": 1, "MOYENNE": 2, "HAUTE": 3, "CRITIQUE": 4}
# Jamais « normaux » : le remède existe ailleurs (politique, mise à jour), ou l'accepter
# reviendrait à accepter une attaque.
JAMAIS_NORMAL = {
    "DESYNC_ACCEPTEE": "Ce serveur se laisse tromper : il faut le mettre à jour, pas l'accepter.",
    "SORTIE_NON_DECLAREE": "Si cette destination est légitime, écrivez-la dans la politique "
                           "(« sorties_autorisees ») : elle seule sera acceptée, pas les autres.",
    "SURVEILLANCE_INTERROMPUE": "Une période sans surveillance ne peut pas être déclarée normale.",
    "TENTATIVE_EVASION": "Une tentative de se cacher ne peut pas être déclarée normale.",
}
JOURS_DEFAUT, JOURS_MAX, JOURS_SEUL = 30, 90, 7
PAUSE_NOMBRE, PAUSE_MINUTES = 5, 10
_VERROU = threading.Lock()


class DecisionRefusee(ValueError):
    """Refus expliqué à la personne (le texte est affiché tel quel)."""


def _maintenant():
    return datetime.now(timezone.utc)


def _date(texte):
    try:
        d = datetime.fromisoformat(str(texte).replace("Z", "+00:00"))
    except ValueError:
        return None
    return d if d.tzinfo else d.replace(tzinfo=timezone.utc)


def saine(d):
    """Décision aux types attendus. Un fichier abîmé ou modifié à la main ne doit ni vider la
    page des résultats (fuzzing du 2026-12-16), ni écarter un constat par accident."""
    textes = ("id", "constat", "genre", "etat", "auteur", "date", "expire", "severite", "motif", "commentaire",
              "responsable", "valide_par", "probleme", "libelle", "cible", "derniere_preuve")
    return (isinstance(d, dict) and all(d.get(k) is None or isinstance(d[k], str) for k in textes)
            and isinstance(d.get("constat"), str) and isinstance(d.get("outils") or [], list)
            and all(isinstance(o, str) for o in d.get("outils") or [])
            and isinstance(d.get("identite") or {}, dict))


def interdit(constat):
    """Pourquoi ce constat ne peut pas être « normal », ou None."""
    if any(str(v.get("id", "")).startswith("MAL-") for v in constat.get("vulnerabilites") or []):
        return "Ce paquet est répertorié comme MALVEILLANT : il doit être retiré."
    return JAMAIS_NORMAL.get(constat.get("probleme"))


class Decisions:
    def __init__(self, chemin):
        self.chemin = str(chemin)

    def lire(self):
        try:
            with open(self.chemin, encoding="utf-8") as f:
                donnees = json.load(f)
        except (OSError, ValueError):
            return []
        return [d for d in donnees if saine(d)] if isinstance(donnees, list) else []

    def _ecrire(self, liste):
        os.makedirs(os.path.dirname(os.path.abspath(self.chemin)), exist_ok=True)
        tmp = self.chemin + ".tmp"
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            json.dump(liste, f, ensure_ascii=False, indent=1)
        os.replace(tmp, self.chemin)

    def ajouter(self, constat, genre, auteur, motif, commentaire="", responsable="", jours=None,
                seul=False):
        """Enregistre une décision et la rend. seul : il n'existe qu'UN compte, la seconde
        personne n'existe donc pas ; la durée est alors réduite et l'écran le dit."""
        commentaire, responsable = str(commentaire or "").strip()[:300], str(responsable or "").strip()[:80]
        if genre not in ("normal", "regle"):
            raise DecisionRefusee("Décision inconnue.")
        if len(commentaire) < 10 and (genre == "regle" or motif == "autre"):
            raise DecisionRefusee("Dites en quelques mots ce qui a été fait ou décidé (10 caractères au moins).")
        grave = RANG.get(constat.get("severite"), 4) >= RANG["HAUTE"]
        if genre == "normal":
            if motif not in MOTIFS:
                raise DecisionRefusee("Choisissez une raison dans la liste.")
            refus = interdit(constat)
            if refus:
                raise DecisionRefusee(refus)
            if not responsable:
                raise DecisionRefusee("Indiquez qui est responsable de ce serveur ou de ce poste.")
            if responsable.casefold() == str(auteur).casefold() and not seul:
                raise DecisionRefusee("Le responsable doit être une autre personne que vous : on ne valide "
                                      "pas son propre serveur.")
        try:
            jours = int(jours or JOURS_DEFAUT)
        except (TypeError, ValueError):
            raise DecisionRefusee("La durée doit être un nombre de jours.") from None
        jours = max(1, min(jours, JOURS_SEUL if grave and seul else JOURS_MAX))
        t = _maintenant()
        d = {
            "id": secrets.token_hex(8), "genre": genre, "constat": constat["id"],
            "probleme": constat.get("probleme"), "libelle": constat.get("libelle"),
            "cible": constat.get("cible"), "severite": constat.get("severite"),
            "outils": constat.get("outils_appeles") or [], "identite": constat.get("identite"),
            "derniere_preuve": constat.get("derniere"),
            "motif": motif if genre == "normal" else "regle", "commentaire": commentaire,
            "responsable": responsable, "auteur": auteur, "date": t.isoformat(timespec="seconds"),
            "expire": (t + timedelta(days=jours)).isoformat(timespec="seconds") if genre == "normal" else None,
            "etat": "proposee" if genre == "normal" and grave and not seul else "active",
            "valide_par": None, "sans_seconde_personne": bool(genre == "normal" and grave and seul),
        }
        with _VERROU:
            liste = self.lire()
            recentes = [x for x in liste if x.get("auteur") == auteur and (_date(x.get("date")) or t)
                        > t - timedelta(minutes=PAUSE_MINUTES)]
            if len(recentes) >= PAUSE_NOMBRE:
                raise DecisionRefusee(f"Vous avez déjà pris {len(recentes)} décisions en {PAUSE_MINUTES} minutes. "
                                      "Faites une pause et relisez-les avant de continuer.")
            for x in liste:                # une seule décision vivante par constat
                if x.get("constat") == d["constat"] and x.get("etat") in ("active", "proposee"):
                    x["etat"] = "remplacee"
            self._ecrire(liste + [d])
        return d

    def _changer(self, ident, controle, **modif):
        with _VERROU:
            liste = self.lire()
            d = next((x for x in liste if x.get("id") == ident), None)
            if d is None:
                raise DecisionRefusee("Cette décision n'existe plus.")
            controle(d)
            d.update(modif)
            self._ecrire(liste)
        return d

    def valider(self, ident, par):
        def controle(d):
            if d.get("etat") != "proposee":
                raise DecisionRefusee("Cette décision n'attend pas de validation.")
            if par == d.get("auteur"):
                raise DecisionRefusee("Une AUTRE personne doit valider cette décision.")
        return self._changer(ident, controle, etat="active", valide_par=par)

    def annuler(self, ident, par):
        def controle(d):
            if d.get("etat") not in ("active", "proposee"):
                raise DecisionRefusee("Cette décision est déjà terminée.")
        return self._changer(ident, controle, etat="annulee", annule_par=par)


def _toujours_valable(d, c, maintenant):
    """(vrai, "") si la décision couvre encore ce constat ; sinon (faux, pourquoi)."""
    if d["genre"] == "regle":
        avant, apres = _date(d.get("derniere_preuve")), _date(c.get("derniere"))
        if avant is None or apres is None or apres > avant:
            return False, "déclaré réglé, mais revu depuis : ce n'est donc pas réglé"
        return True, ""
    fin = _date(d.get("expire"))
    if fin is None or fin < maintenant:
        return False, "l'accord « normal chez nous » a expiré : à revoir"
    if RANG.get(c.get("severite"), 4) > RANG.get(d.get("severite"), 0):
        return False, "accepté auparavant, mais le problème s'est aggravé"
    nouveaux = sorted(set(c.get("outils_appeles") or []) - set(d.get("outils") or []))
    if nouveaux:
        return False, f"accepté auparavant, mais un nouvel outil a été appelé : {', '.join(nouveaux[:5])}"
    avant, apres = d.get("identite") or {}, c.get("identite") or {}
    if avant.get("nom") and apres.get("nom") and avant["nom"] != apres["nom"]:
        return False, "accepté auparavant, mais un autre logiciel répond à cette adresse"
    return True, ""


def appliquer(constats, liste, maintenant=None):
    """Ajoute à chaque constat sa décision éventuelle, et « ecarte » (vrai : à ne plus mettre en
    avant). Ne retire JAMAIS un constat de la liste."""
    maintenant = maintenant or _maintenant()
    vivantes = {d["constat"]: d for d in liste if saine(d) and d.get("etat") in ("active", "proposee")
                and d.get("genre") in ("normal", "regle")}
    for c in constats:
        d = vivantes.get(c["id"])
        c["ecarte"] = False
        c["normal_possible"] = interdit(c) is None
        if not d:
            continue
        c["decision"] = {k: d.get(k) for k in ("id", "genre", "motif", "commentaire", "responsable", "auteur",
                                               "date", "expire", "etat", "valide_par", "sans_seconde_personne")}
        valable, pourquoi = _toujours_valable(d, c, maintenant)
        if not valable:
            c["decision"]["perimee"] = pourquoi
        elif d["etat"] == "active":
            c["ecarte"] = True
    return constats
