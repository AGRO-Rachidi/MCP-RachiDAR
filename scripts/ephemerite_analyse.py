#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Analyse de la validation reelle de l'ephemerite (mission 7-bis, 7B.1 c).

Compare, serveur par serveur, trois verdicts pour chaque detecteur :

1. PREDICTION DU PLAN : le modele de banc_ephemerite.py, avec les instants
   PREVUS (serveur joignable des sa naissance, mort exacte).
2. PREDICTION RECALCULEE : le meme modele applique aux instants REELS, avec
   une disponibilite qui commence quand le serveur ecrit qu'il ecoute (journal
   Docker horodate) et finit quand on lance sa mort. L'ecart 1 -> 2 mesure ce
   que le modele ignore (delai de demarrage, latences).
3. OBSERVE :
   - passif : notre sonde Zeek (paquet + zeek_parser, sans politique) a leve au
     moins une alerte pour ce serveur sur un flux du CLIENT LEGITIME. Les flux du
     scanner sont EXCLUS (sinon le passif verrait des serveurs grace au scanner) ;
   - actif : le scanner a obtenu l'inventaire d'outils lors d'un passage.
   L'ecart 2 -> 3 mesure ce que fait la vraie chaine de detection.

Usage : python scripts/ephemerite_analyse.py <dossier_du_run>
Bibliotheque standard + modules du projet.
"""
import json, os, sys

RACINE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path[:0] = [os.path.join(RACINE, "analyzer")]
import zeek_parser as z  # noqa: E402

IP_CLIENT = "172.20.30.251"
IP_SCANNER = "172.20.30.250"


def oui(b):
    return "oui" if b else "non"


def main():
    d = sys.argv[1]
    plan = json.load(open(os.path.join(d, "plan.json")))
    evts = [json.loads(l) for l in open(os.path.join(d, "evenements.jsonl"))]
    t0 = next(e["t0_epoch"] for e in evts if e["type"] == "debut")

    # Alertes de notre sonde Zeek sur le run, sans politique.
    tmp = os.path.join(d, "alertes_zeek.jsonl")
    open(tmp, "w").close()
    # Dossier d'un run (zeek/http.log) ou copie versionnee (zeek_http.log).
    http = os.path.join(d, "zeek", "http.log")
    if not os.path.exists(http):
        http = os.path.join(d, "zeek_http.log")
    z.analyser_zeek_http(http, chemin_log=tmp, politique=None)
    alertes = [json.loads(l) for l in open(tmp) if l.strip()]

    lignes, totaux = [], {k: 0 for k in
                          ("pp", "rp", "op", "pa", "ra", "oa", "acc_p", "acc_a")}
    for s in plan["serveurs"]:
        sid, ip = s["id"], s["ip"]
        nais = next((e for e in evts if e["type"] == "naissance"
                     and e["id"] == sid), {})
        mort = next((e for e in evts if e["type"] == "mort"
                     and e["id"] == sid), {})
        t_ecoute = mort.get("t_ecoute")
        t_fin = mort.get("t_debut")
        dispo = (t_ecoute is not None and t_fin is not None
                 and t_ecoute < t_fin)
        reqs = [e for e in evts if e["type"] == "requete" and e["id"] == sid]
        sondes = []
        for e in evts:
            if e["type"] != "scan":
                continue
            for r in e["resultats"]:
                if r["cible"].startswith(ip + ":"):
                    sondes.append((r["ts"] - t0, r["outils"]))
        # 2. prediction recalculee sur les instants reels
        rp = dispo and any(t_ecoute <= q["t_debut"] <= t_fin for q in reqs)
        ra = dispo and any(t_ecoute <= t <= t_fin for t, _ in sondes)
        # 3. observe
        al_client = [a for a in alertes if a.get("serveur_ip") == ip
                     and a.get("client_ip") == IP_CLIENT]
        al_scan = [a for a in alertes if a.get("serveur_ip") == ip
                   and a.get("client_ip") == IP_SCANNER]
        op = bool(al_client)
        oa = any(ok for _, ok in sondes)
        pp, pa = s["prediction_passif"], s["prediction_actif"]
        for k, v in (("pp", pp), ("rp", rp), ("op", op), ("pa", pa),
                     ("ra", ra), ("oa", oa), ("acc_p", pp == op),
                     ("acc_a", pa == oa)):
            totaux[k] += bool(v)
        lignes.append({
            "id": sid, "trafic": "oui" if s["taux"] > 0 else "fantome",
            "vie_prevue": f"{s['naissance']:.0f}-{s['mort']:.0f}",
            "vie_reelle": (f"{t_ecoute:.0f}-{t_fin:.0f}" if dispo
                           else f"jamais joignable (lance a {nais.get('t', 0):.0f}, "
                                f"ecoute a {t_ecoute}, fin {t_fin})"),
            "req_ok": f"{sum('200' in q['reponse'] for q in reqs)}/{len(reqs)}",
            "pp": pp, "rp": rp, "op": op, "pa": pa, "ra": ra, "oa": oa,
            "al_client": len(al_client), "al_scan": len(al_scan)})

    n = len(lignes)
    print("| Serveur | Trafic | Vie prévue (s) | Vie réelle joignable (s) | "
          "Requêtes 200 | Passif : plan / recalc. / observé | "
          "Actif : plan / recalc. / observé | Alertes client / scanner |")
    print("|---|---|---|---|---|---|---|---|")
    for l in lignes:
        print(f"| {l['id']} | {l['trafic']} | {l['vie_prevue']} | "
              f"{l['vie_reelle']} | {l['req_ok']} | "
              f"{oui(l['pp'])} / {oui(l['rp'])} / {oui(l['op'])} | "
              f"{oui(l['pa'])} / {oui(l['ra'])} / {oui(l['oa'])} | "
              f"{l['al_client']} / {l['al_scan']} |")
    print()
    print(f"Passif : plan {totaux['pp']}/{n}, recalcule {totaux['rp']}/{n}, "
          f"observe {totaux['op']}/{n} ; accord plan/observe "
          f"{totaux['acc_p']}/{n}")
    print(f"Actif  : plan {totaux['pa']}/{n}, recalcule {totaux['ra']}/{n}, "
          f"observe {totaux['oa']}/{n} ; accord plan/observe "
          f"{totaux['acc_a']}/{n}")
    # M9.5 : detecteur HYBRIDE (passif OU actif). Les deux detecteurs ont tourne
    # EN MEME TEMPS sur les memes serveurs pendant ce run : l'union se calcule
    # sur ce meme run, sans nouvelle execution.
    hp = sum(bool(l["pp"] or l["pa"]) for l in lignes)
    hr = sum(bool(l["rp"] or l["ra"]) for l in lignes)
    ho = sum(bool(l["op"] or l["oa"]) for l in lignes)
    hacc = sum(bool(l["pp"] or l["pa"]) == bool(l["op"] or l["oa"]) for l in lignes)
    fant = [l for l in lignes if l["trafic"] == "fantome"]
    print(f"Hybride : plan {hp}/{n}, recalcule {hr}/{n}, observe {ho}/{n} ; "
          f"accord plan/observe {hacc}/{n}")
    print("Hybride par serveur (observe) : "
          + ", ".join(f"{l['id']} {oui(l['op'] or l['oa'])}" for l in lignes))
    print(f"Fantomes vus : passif {sum(bool(l['op']) for l in fant)}/{len(fant)}, "
          f"actif {sum(bool(l['oa']) for l in fant)}/{len(fant)}, "
          f"hybride {sum(bool(l['op'] or l['oa']) for l in fant)}/{len(fant)}")
    # Delai entre la naissance prevue et l'instant ou le serveur ecoute vraiment.
    ecoute = {e["id"]: e.get("t_ecoute") for e in evts if e["type"] == "mort"}
    delais = {s["id"]: round(ecoute[s["id"]] - s["naissance"], 1)
              for s in plan["serveurs"] if ecoute.get(s["id"]) is not None}
    print(f"Delai naissance prevue -> serveur a l'ecoute (s) : {delais}")
    print(f"Alertes dues au scanner (exclues du passif) : "
          f"{sum(l['al_scan'] for l in lignes)}")


if __name__ == "__main__":
    main()
