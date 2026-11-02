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
    args = ap.parse_args()

    # Calibrage de T_vie : ~41.6% des vies < 0.3*W (ancrage arXiv:2608.00150).
    T_vie = 0.3 * args.W / 0.538
    # Deux rythmes de scan : au pas de la duree de vie moyenne, et deux fois plus lent.
    deltas = [round(T_vie, 2), round(2 * T_vie, 2)]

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
