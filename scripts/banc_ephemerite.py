#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Banc d'ephemerite (M7.3) : actif periodique CONTRE passif continu.

CE QUE CE SCRIPT EST, ET N'EST PAS.
C'est une SIMULATION a evenements discrets des deux PARADIGMES DE COLLECTE,
pas une mesure de nos regles de detection. Que la sonde passive detecte du
VRAI trafic MCP est deja etabli ailleurs (M7.1 clients reels, corpus 48/48) ;
ici on ne modelise QUE la visibilite dans le temps : qui, de l'actif
(interroge a intervalles) ou du passif (observe en continu), VOIT un serveur
qui apparait puis disparait.

MODELE (toutes les hypotheses sont explicites).
- Fenetre d'observation W. N serveurs. Serveur i : naissance b_i ~ Uniforme(0,
  0.7*W) ; duree de vie L_i ~ Exponentielle de moyenne T_vie. Mort = b_i + L_i.
- Calibrage de T_vie sur l'ANCRAGE de terrain (arXiv:2608.00150) : environ
  41,6 % des serveurs vivent moins de 0.3*W. Pour une exponentielle,
  P(L<x)=1-exp(-x/moyenne) ; on resout pour x=0.3*W -> T_vie = 0.3*W/0.538.
  (L'echelle de temps reelle jours->unites de lab est comprimee : hypothese.)
- PASSIF continu : voit tout serveur qui EMET du trafic pendant qu'il vit. On
  suppose (cf. plan) une premiere emission a b_i + d (le client se connecte peu
  apres la naissance), d petit. Donc le passif detecte tout serveur qui parle,
  au delai d. Un serveur qui ne parle jamais n'est vu par personne (limite
  commune, pas un biais).
- ACTIF periodique, pas Delta : scans aux instants 0, Delta, 2*Delta, ... On lui
  DONNE l'avantage maximal : il connait toutes les adresses d'avance. Il detecte
  i s'il existe un instant de scan dans [b_i, b_i+L_i]. Delai = premier scan
  >= b_i et <= mort, moins b_i. Sinon : MANQUE (vie entiere entre deux scans).

SORTIES : proportion detectee et delai jusqu'a premiere detection, par
detecteur, sur plusieurs graines fixes, avec la DISPERSION (min / mediane /
max). Bibliotheque standard uniquement.
"""
import argparse, math, random, statistics


def une_graine(graine, N, W, T_vie, deltas, d_emission):
    rng = random.Random(graine)
    serveurs = []
    for _ in range(N):
        b = rng.uniform(0.0, 0.7 * W)
        L = rng.expovariate(1.0 / T_vie)
        serveurs.append((b, b + L))  # (naissance, mort)

    # Passif continu : detecte tout serveur qui emet (b + d) avant sa mort.
    passif_det, passif_delais = 0, []
    for b, mort in serveurs:
        if b + d_emission <= mort:         # le serveur parle avant de mourir
            passif_det += 1
            passif_delais.append(d_emission)

    # Actif periodique, pour chaque pas Delta.
    actif = {}
    for delta in deltas:
        det, delais = 0, []
        for b, mort in serveurs:
            # premier instant de scan >= b
            k = math.ceil(b / delta)
            s = k * delta
            if s <= mort:                  # un scan tombe pendant la vie
                det += 1
                delais.append(s - b)
        actif[delta] = (det / N, delais)

    return passif_det / N, passif_delais, actif


# ---------------------------------------------------------------------------
# Modele affine (mission 7-bis, 7B.1) : trafic de Poisson par serveur.
#
# HYPOTHESE CENTRALE, ecrite explicitement : la sonde passive ne voit un
# serveur QUE s'il recoit au moins une requete pendant sa vie, sur le segment
# observe. Un serveur qui ne recoit aucun trafic (fantome inactif) est
# invisible au passif. L'actif, lui, ne depend pas du trafic : il voit tout
# serveur vivant au moment d'un de ses passages.
#
# Differences avec le modele historique (M7.3, conserve tel quel ci-dessus pour
# que le score A publie reste reproductible) : le trafic est un processus de
# Poisson de taux r (et non une emission certaine a delai fixe) ; les vies sont
# tronquees a la fenetre W ; l'actif ne scanne qu'aux instants <= W.
# ---------------------------------------------------------------------------

def tirer_serveurs(rng, N, W, T_vie, taux):
    """Tire N serveurs : naissance, mort (tronquee a W), instants de requete.

    taux : un flottant (meme taux pour tous) ou une liste de N taux.
    """
    taux_liste = taux if isinstance(taux, list) else [taux] * N
    serveurs = []
    for i in range(N):
        b = rng.uniform(0.0, 0.7 * W)
        mort = min(b + rng.expovariate(1.0 / T_vie), W)
        r = taux_liste[i]
        requetes, t = [], b
        while r > 0:
            t += rng.expovariate(r)
            if t >= mort:
                break
            requetes.append(t)
        serveurs.append({"naissance": b, "mort": mort, "taux": r,
                         "requetes": requetes})
    return serveurs


def instants_scan(delta, W, phase=0.0):
    out, s = [], phase
    while s <= W:
        out.append(s)
        s += delta
    return out


def detecte_passif(s):
    """(detecte, delai) : premiere requete observee pendant la vie."""
    if s["requetes"]:
        return True, s["requetes"][0] - s["naissance"]
    return False, None


def detecte_actif(s, scans):
    """(detecte, delai) : premier passage du scanner pendant la vie."""
    for t in scans:
        if s["naissance"] <= t <= s["mort"]:
            return True, t - s["naissance"]
    return False, None


def sensibilite(N, W, T_vie, deltas, graines, rT_grille):
    """Proportions detectees par detecteur, pour chaque taux r = rT / T_vie.

    La PHASE du scanner est tiree au hasard dans [0, Delta) pour chaque graine :
    un scanner reel n'est pas synchronise sur le debut de la fenetre
    d'observation. Avec une phase nulle et Delta > W, le scanner ne passerait
    qu'a t = 0, avant toute naissance, et l'actif tomberait artificiellement a
    0 % (artefact constate puis corrige avant publication).
    """
    lignes = []
    for rT in rT_grille:
        r = rT / T_vie
        par_graine = {"passif": []}
        par_graine.update({d: [] for d in deltas})
        # M9.5 : détecteur HYBRIDE = passif continu OU actif périodique, qui
        # tournent en même temps sur les mêmes serveurs (union des détections).
        par_graine.update({("hyb", d): [] for d in deltas})
        total = {"passif": 0}
        total.update({d: 0 for d in deltas})
        total.update({("hyb", d): 0 for d in deltas})
        n_total = 0
        for g in graines:
            rng = random.Random(g)
            serveurs = tirer_serveurs(rng, N, W, T_vie, r)
            n_total += N
            k = sum(detecte_passif(s)[0] for s in serveurs)
            par_graine["passif"].append(k / N)
            total["passif"] += k
            for j, d in enumerate(deltas):
                phase = random.Random(1000 * g + j).uniform(0.0, d)
                sc = instants_scan(d, W, phase)
                k = sum(detecte_actif(s, sc)[0] for s in serveurs)
                par_graine[d].append(k / N)
                total[d] += k
                kh = sum(detecte_passif(s)[0] or detecte_actif(s, sc)[0] for s in serveurs)
                par_graine[("hyb", d)].append(kh / N)
                total[("hyb", d)] += kh
        lignes.append((rT, {c: total[c] / n_total for c in total}, par_graine))
    return lignes


def svg_courbe(lignes, deltas, T_vie, chemin):
    """Figure SVG statique (bibliotheque standard), clair et sombre.

    Abscisse ORDINALE (grille de r.T non lineaire, 0 inclus) : l'ecrire dans la
    legende de figure. Trois series : passif (trait plein), actif pas T
    (tirets), actif pas 2T (pointilles). Etiquettes directes en bout de courbe,
    car la couleur seule ne doit pas porter l'identite.
    """
    L, H = 680, 400
    mg, md, mh, mb = 64, 150, 84, 64
    pw, ph = L - mg - md, H - mh - mb
    n = len(lignes)
    def x(i):
        return mg + (pw * i / (n - 1) if n > 1 else 0)
    def y(p):
        return mh + ph * (1 - p)
    series = [("passif", "Passif continu", "s1", ""),
              (deltas[0], "Actif, pas T", "s2", "6 4"),
              (deltas[1], "Actif, pas 2T", "s3", "2 4")]
    o = []
    o.append(f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {L} {H}" '
             f'width="{L}" height="{H}" role="img" '
             f'aria-labelledby="titre desc">')
    o.append('<title id="titre">Taux de détection selon le trafic par serveur'
             '</title>')
    o.append('<desc id="desc">Proportion de serveurs éphémères détectés par une '
             'sonde passive continue et par un scanner actif periodique, en '
             'fonction du nombre moyen de requêtes reçues par durée de vie '
             'moyenne. À trafic nul le passif ne voit rien et l\'actif gagne.'
             '</desc>')
    o.append('<style>'
             ':root{--fond:#fcfcfb;--t1:#0b0b0b;--t2:#52514e;--grille:#e4e3df;'
             '--s1:#2a78d6;--s2:#eb6834;--s3:#1baf7a}'
             '@media (prefers-color-scheme:dark){:root{--fond:#1a1a19;'
             '--t1:#f0efec;--t2:#c3c2b7;--grille:#383835;--s1:#3987e5;'
             '--s2:#d95926;--s3:#199e70}}'
             'text{font-family:system-ui,-apple-system,"Segoe UI",sans-serif}'
             '</style>')
    o.append(f'<rect width="{L}" height="{H}" style="fill:var(--fond)"/>')
    o.append(f'<text x="{mg}" y="26" font-size="15" font-weight="600" '
             'style="fill:var(--t1)">Serveurs vus, selon le trafic qu\'ils '
             'reçoivent</text>')
    o.append(f'<text x="{mg}" y="44" font-size="12" style="fill:var(--t2)">'
             f'Simulation, T = {T_vie:.1f} (durée de vie moyenne), proportion '
             'groupée sur toutes les graines</text>')
    # Legende (toujours presente pour >= 2 series), en plus des etiquettes
    # directes : echantillon de trait (couleur ET motif) puis nom.
    lx = mg
    for cle, nom, var, tirets in series:
        dash = f' stroke-dasharray="{tirets}"' if tirets else ""
        o.append(f'<line x1="{lx}" x2="{lx+22}" y1="62" y2="62" stroke-width="2"'
                 f'{dash} style="stroke:var(--{var})"/>')
        o.append(f'<text x="{lx+28}" y="66" font-size="12" '
                 f'style="fill:var(--t1)">{nom}</text>')
        lx += 28 + 8 * len(nom) + 24
    for p in (0, 0.25, 0.5, 0.75, 1.0):
        o.append(f'<line x1="{mg}" x2="{mg+pw}" y1="{y(p):.1f}" y2="{y(p):.1f}" '
                 'stroke-width="1" style="stroke:var(--grille)"/>')
        o.append(f'<text x="{mg-8}" y="{y(p)+4:.1f}" font-size="11" '
                 f'text-anchor="end" style="fill:var(--t2)">{int(p*100)} %</text>')
    for i, (rT, _, _) in enumerate(lignes):
        lab = f"{rT:g}"
        o.append(f'<text x="{x(i):.1f}" y="{mh+ph+18}" font-size="11" '
                 f'text-anchor="middle" style="fill:var(--t2)">{lab}</text>')
    o.append(f'<text x="{mg+pw/2:.1f}" y="{H-18}" font-size="12" '
             'text-anchor="middle" style="fill:var(--t2)">Requêtes reçues par '
             'durée de vie moyenne (r × T), échelle non linéaire</text>')
    fins = []
    for cle, nom, var, tirets in series:
        pts = " ".join(f"{x(i):.1f},{y(t[cle]):.1f}"
                       for i, (_, t, _) in enumerate(lignes))
        dash = f' stroke-dasharray="{tirets}"' if tirets else ""
        o.append(f'<polyline points="{pts}" fill="none" stroke-width="2" '
                 f'stroke-linejoin="round"{dash} style="stroke:var(--{var})"/>')
        for i, (_, t, _) in enumerate(lignes):
            o.append(f'<circle cx="{x(i):.1f}" cy="{y(t[cle]):.1f}" r="4" '
                     f'stroke-width="2" style="fill:var(--{var});'
                     f'stroke:var(--fond)"><title>{nom}, r × T = '
                     f'{lignes[i][0]:g} : {100*t[cle]:.0f} %</title></circle>')
        fins.append([y(lignes[-1][1][cle]), nom, var])
    # etiquettes directes, decalees pour ne pas se chevaucher
    fins.sort()
    for k in range(1, len(fins)):
        if fins[k][0] - fins[k-1][0] < 16:
            fins[k][0] = fins[k-1][0] + 16
    for yy, nom, var in fins:
        o.append(f'<line x1="{mg+pw+6}" x2="{mg+pw+20}" y1="{yy:.1f}" '
                 f'y2="{yy:.1f}" stroke-width="2" style="stroke:var(--{var})"/>')
        o.append(f'<text x="{mg+pw+24}" y="{yy+4:.1f}" font-size="12" '
                 f'style="fill:var(--t1)">{nom}</text>')
    o.append('</svg>')
    with open(chemin, "w", encoding="utf-8") as f:
        f.write("\n".join(o) + "\n")


def exporter_plan(chemin, graine, N, W, T_vie, delta, taux_actif,
                  part_fantome):
    """Plan d'execution REELLE (7B.1) et predictions du modele, en JSON.

    Les premiers round(part_fantome*N) serveurs sont des fantomes (taux 0), les
    autres recoivent du trafic au taux taux_actif. Les instants de naissance, de
    mort, de requete et de scan sont figes ici : l'execution reelle les rejoue,
    et l'on compare ensuite l'observe a la prediction serveur par serveur.
    """
    import json
    rng = random.Random(graine)
    nf = round(part_fantome * N)
    taux = [0.0] * nf + [taux_actif] * (N - nf)
    serveurs = tirer_serveurs(rng, N, W, T_vie, taux)
    scans = instants_scan(delta, W)
    for i, s in enumerate(serveurs):
        s["id"] = f"eph{i+1}"
        s["ip"] = f"172.20.30.{10+i}"
        s["prediction_passif"] = detecte_passif(s)[0]
        s["prediction_actif"] = detecte_actif(s, scans)[0]
    plan = {"graine": graine, "N": N, "W": W, "T_vie": T_vie, "delta": delta,
            "taux_actif": taux_actif, "part_fantome": part_fantome,
            "scans": scans, "serveurs": serveurs}
    with open(chemin, "w", encoding="utf-8") as f:
        json.dump(plan, f, indent=2)
    return plan


def resume(valeurs):
    if not valeurs:
        return "n/a"
    return (f"min {min(valeurs):.2f} / med {statistics.median(valeurs):.2f} "
            f"/ max {max(valeurs):.2f}")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--N", type=int, default=20)
    ap.add_argument("--W", type=float, default=100.0, help="fenetre (unites lab)")
    ap.add_argument("--graines", type=int, nargs="+",
                    default=[1, 2, 3, 4, 5, 6, 7])
    ap.add_argument("--d-emission", type=float, default=1.0)
    # Mission 7-bis (7B.1) : sensibilite au trafic, figure, plan d'execution reelle.
    ap.add_argument("--sensibilite", action="store_true",
                    help="balayage du taux de trafic par serveur (modele affine)")
    ap.add_argument("--graines-sensibilite", type=int, default=50,
                    help="nombre de graines (1..n) pour la sensibilite")
    ap.add_argument("--svg", help="ecrire la courbe de sensibilite en SVG")
    ap.add_argument("--hybride", action="store_true",
                    help="M9.5 : ajouter le detecteur hybride (passif OU actif)")
    ap.add_argument("--plan", help="exporter un plan d'execution reelle (JSON)")
    ap.add_argument("--plan-graine", type=int, default=11)
    ap.add_argument("--plan-N", type=int, default=8)
    ap.add_argument("--plan-W", type=float, default=600.0, help="secondes")
    ap.add_argument("--plan-T", type=float, default=90.0, help="vie moyenne (s)")
    ap.add_argument("--plan-delta", type=float, default=90.0, help="pas du scan (s)")
    ap.add_argument("--plan-taux", type=float, default=1/30, help="requetes/s")
    ap.add_argument("--plan-fantomes", type=float, default=0.5,
                    help="part de serveurs sans aucun trafic")
    args = ap.parse_args()

    # Calibrage de T_vie : ~41.6% des vies < 0.3*W (ancrage arXiv:2608.00150).
    T_vie = 0.3 * args.W / 0.538
    # Deux rythmes de scan : au pas de la duree de vie moyenne, et deux fois plus lent.
    deltas = [round(T_vie, 2), round(2 * T_vie, 2)]

    if args.plan:
        plan = exporter_plan(args.plan, args.plan_graine, args.plan_N,
                             args.plan_W, args.plan_T, args.plan_delta,
                             args.plan_taux, args.plan_fantomes)
        print(f"# Plan ecrit : {args.plan}")
        print(f"scans : {[round(t) for t in plan['scans']]}")
        for s in plan["serveurs"]:
            print(f"{s['id']} {s['ip']} vie [{s['naissance']:6.1f}, "
                  f"{s['mort']:6.1f}] taux={s['taux']:.4f} "
                  f"requetes={len(s['requetes'])} "
                  f"prediction passif={s['prediction_passif']} "
                  f"actif={s['prediction_actif']}")
        return

    if args.sensibilite:
        graines = list(range(1, args.graines_sensibilite + 1))
        grille = [0, 0.1, 0.25, 0.5, 1, 2, 4, 8]
        lignes = sensibilite(args.N, args.W, T_vie, deltas, graines, grille)
        print("# Sensibilite au trafic (modele affine : Poisson, vies tronquees a W)")
        print(f"N={args.N} par graine, {len(graines)} graines, W={args.W}, "
              f"T_vie={T_vie:.2f}, deltas={deltas}")
        print("rT | passif groupe [min-max] | actif pas T [min-max] | "
              "actif pas 2T [min-max]"
              + (" | hybride pas T [min-max] | hybride pas 2T [min-max]" if args.hybride else ""))
        for rT, tot, pg in lignes:
            def f(c):
                return (f"{100*tot[c]:5.1f} % [{100*min(pg[c]):.0f}-"
                        f"{100*max(pg[c]):.0f}]")
            hyb = (f" | {f(('hyb', deltas[0]))} | {f(('hyb', deltas[1]))}"
                   if args.hybride else "")
            print(f"{rT:>4g} | {f('passif')} | {f(deltas[0])} | {f(deltas[1])}{hyb}")
        # Croisement : premier rT ou le passif depasse chaque actif.
        for d in deltas:
            croise = next((rT for rT, tot, _ in lignes
                           if tot["passif"] >= tot[d]), None)
            print(f"passif >= actif(pas {d}) a partir de rT = {croise}")
        if args.svg:
            svg_courbe(lignes, deltas, T_vie, args.svg)
            print(f"# Figure ecrite : {args.svg}")
        return

    print(f"# Banc d'ephemerite (SIMULATION des paradigmes de collecte)")
    print(f"N={args.N}  W={args.W}  T_vie={T_vie:.2f}  "
          f"(41.6% des vies < {0.3*args.W:.1f})  deltas={deltas}  "
          f"graines={args.graines}")
    print()

    passif_props, passif_tt = [], []
    actif_props = {dt: [] for dt in deltas}
    actif_tt = {dt: [] for dt in deltas}
    for g in args.graines:
        pprop, pdel, actif = une_graine(g, args.N, args.W, T_vie, deltas,
                                        args.d_emission)
        passif_props.append(pprop)
        passif_tt.extend(pdel)
        for dt in deltas:
            prop, delais = actif[dt]
            actif_props[dt].append(prop)
            actif_tt[dt].extend(delais)

    print("## Proportion de serveurs DETECTES (par graine -> dispersion)")
    print(f"- PASSIF continu        : {resume([100*p for p in passif_props])} %")
    for dt in deltas:
        print(f"- ACTIF pas Delta={dt:<6}: "
              f"{resume([100*p for p in actif_props[dt]])} %")
    print()
    print("## Delai jusqu'a la PREMIERE detection (unites lab, sur serveurs detectes)")
    print(f"- PASSIF continu        : {resume(passif_tt)}")
    for dt in deltas:
        print(f"- ACTIF pas Delta={dt:<6}: {resume(actif_tt[dt])}")
    print()
    manques = {dt: [args.N - round(p*args.N) for p in actif_props[dt]]
               for dt in deltas}
    print("## Serveurs MANQUES par l'actif (apparus et disparus entre deux scans)")
    for dt in deltas:
        tot = sum(manques[dt])
        print(f"- Delta={dt:<6}: {tot} manques sur {args.N*len(args.graines)} "
              f"(toutes graines)")


if __name__ == "__main__":
    main()
