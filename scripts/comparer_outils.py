#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Tableau chiffre de la comparaison (M7.2, complete en mission 7-bis, 7B.3).

Pour chaque outil PASSIF et chaque cible du corpus de reference (4 captures) :
alertes emises, vrais positifs, faux positifs, faux negatifs, et ressources
(temps, pic memoire). Outils :
  - Suricata 7.0.7 + ET Open (instantane de docs/COMPARAISON.md) ;
  - Zeek generique (sans notre paquet) + nos regles (zeek_parser) ;
  - MCP-RachiDAR, sonde PCAP ;
  - MCP-RachiDAR, Zeek + paquet.
Toutes les detections AVEC la politique. Le scanner actif (snyk-agent-scan) ne
travaille pas par flux : ses constats sont mesures a part.

VERITE TERRAIN, sans rien inventer : etiquettes.csv, colonne
alertes_politique_attendues, flux par flux (cle : port client dans la capture).
Un type d'alerte marque "(faux positif attendu)" dans l'une des deux colonnes
(cas L08, nom DNS interne legitime) est compte comme FAUX positif s'il sort.
  VP = types obtenus et attendus ; FP = types obtenus non attendus (ou marques
  faux positif) ; FN = types attendus non obtenus.
Les alertes de niveau serveur (sans port client : SERVEUR_NON_DECLARE,
HOTES_MULTIPLES, FREQUENCE_ANORMALE...) ne se rattachent a aucun flux : elles
sont comptees a part, sans classement VP/FP.

Ressources : temps mur et pic memoire du moteur sur les 4 captures (cgroup du
conteneur pour Suricata et Zeek ; /usr/bin/time pour la sonde PCAP). Machine
du labo (i5 de 2014), un outil a la fois : ordres de grandeur, pas un banc.

Usage : python scripts/comparer_outils.py   (ecrit mesures/m7b3-outils/)
"""
import csv, json, os, re, subprocess, sys, tempfile, time
from collections import defaultdict

RACINE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path[:0] = [os.path.join(RACINE, "analyzer")]
import mcp_fingerprint as m            # noqa: E402
import zeek_parser as z                # noqa: E402
from politique import Politique        # noqa: E402

CORPUS = os.path.join(RACINE, "datasets", "mcp-rachidar-corpus-v1")
SORTIE = os.path.join(RACINE, "mesures", "m7b3-outils")
CAPTURES = ["heritee-sans-etat", "heritee-session-pinot",
            "moderne-2026-07-28", "heritee-inspector-cve-2025-49596"]
REGLES = os.path.join(RACINE, "mesures", "m7.2-comparaison", "all.rules")
PY = sys.executable


def sh(args):
    return subprocess.run(args, capture_output=True, text=True)


def types(texte):
    """Types d'alerte d'une cellule d'etiquette ('A+B (commentaire)')."""
    texte = re.sub(r"\(.*?\)", "", texte or "")
    return {t.strip() for t in texte.split("+")
            if t.strip() and t.strip() != "aucune"}


def faux_positifs_marques(ligne):
    fp = set()
    for col in ("alertes_attendues", "alertes_politique_attendues"):
        for morceau in (ligne[col] or "").split("+"):
            if "faux positif" in morceau:
                fp.add(re.sub(r"\(.*?\)", "", morceau).strip())
    return fp


def etiquettes():
    par_capture = defaultdict(list)
    with open(os.path.join(CORPUS, "etiquettes.csv"), encoding="utf-8") as f:
        for l in csv.DictReader(f):
            nom = os.path.basename(l["capture"]).replace(".pcap", "")
            par_capture[nom].append(l)
    return par_capture


def peak_conteneur(image, commande, volumes):
    """Lance une commande dans un conteneur jetable ; renvoie (duree, Mo)."""
    args = ["docker", "run", "--rm", "--entrypoint", "sh"]
    for v in volumes:
        args += ["-v", v]
    args += [image, "-c", commande + "; cat /sys/fs/cgroup/memory.peak"]
    t = time.time()
    r = sh(args)
    duree = time.time() - t
    try:
        mo = int(r.stdout.strip().splitlines()[-1]) / 1e6
    except (ValueError, IndexError):
        mo = float("nan")
    return duree, mo


def alertes_jsonl(chemin):
    return [json.loads(l) for l in open(chemin) if l.strip()]


def main():
    os.makedirs(SORTIE, exist_ok=True)
    pol = Politique.charger(os.path.join(RACINE, "policy", "mcp_autorises.yml"))
    etiq = etiquettes()
    tmp = tempfile.mkdtemp(dir=SORTIE)
    res = {}        # outil -> {"alertes": {capture: [...]}, "temps": s, "mo": max}

    # --- Suricata + ET Open
    out = {"alertes": {}, "temps": 0.0, "mo": 0.0}
    for c in CAPTURES:
        d = os.path.join(tmp, "suri-" + c)
        os.makedirs(d)
        dt, mo = peak_conteneur(
            "jasonish/suricata:7.0.7",
            f"suricata -r /data/datasets/mcp-rachidar-corpus-v1/captures/{c}.pcap "
            f"-S /data/mesures/m7.2-comparaison/all.rules -l /out "
            f"--set vars.address-groups.HOME_NET=[172.20.0.0/16] "
            f"--set vars.address-groups.EXTERNAL_NET=any >/dev/null 2>&1",
            [f"{RACINE}:/data:ro", f"{d}:/out"])
        eve = os.path.join(d, "eve.json")
        n = sum(1 for l in open(eve) if '"event_type":"alert"' in l) \
            if os.path.exists(eve) else 0
        out["alertes"][c] = [{"type": "SURICATA", "client_port": None}] * n
        out["temps"] += dt
        out["mo"] = max(out["mo"], mo)
    res["Suricata + ET Open"] = out

    # --- Zeek generique et Zeek + paquet (moteur), puis nos regles
    for nom, paquet, journal in (
            ("Zeek sans paquet", "", "http.log"),
            ("MCP-RachiDAR Zeek + paquet",
             "/data/zeek-mcp-rachidar/scripts", "http.log")):
        out = {"alertes": {}, "temps": 0.0, "mo": 0.0}
        for c in CAPTURES:
            d = os.path.join(tmp, nom.replace(" ", "_") + "-" + c)
            os.makedirs(d)
            os.chmod(d, 0o777)
            dt, mo = peak_conteneur(
                "zeek/zeek:9.0.0",
                f"cd /out && zeek -C -r /data/datasets/mcp-rachidar-corpus-v1/"
                f"captures/{c}.pcap {paquet} LogAscii::use_json=T >/dev/null 2>&1",
                [f"{RACINE}:/data:ro", f"{d}:/out"])
            al = os.path.join(d, "alertes.jsonl")
            open(al, "w").close()
            t = time.time()
            z.analyser_zeek_http(os.path.join(d, journal), chemin_log=al,
                                 politique=pol)
            dt += time.time() - t
            out["alertes"][c] = alertes_jsonl(al)
            out["temps"] += dt
            out["mo"] = max(out["mo"], mo)
        res[nom] = out

    # --- Sonde PCAP (processus separe, mesure par /usr/bin/time)
    out = {"alertes": {}, "temps": 0.0, "mo": 0.0}
    for c in CAPTURES:
        al = os.path.join(tmp, f"pcap-{c}.jsonl")
        code = ("import sys; sys.path.insert(0, %r); import mcp_fingerprint as m; "
                "from politique import Politique; "
                "m.analyser_pcap(%r, chemin_log=%r, politique=Politique.charger(%r))"
                % (os.path.join(RACINE, "analyzer"),
                   os.path.join(CORPUS, "captures", c + ".pcap"), al,
                   os.path.join(RACINE, "policy", "mcp_autorises.yml")))
        t = time.time()
        r = sh(["/usr/bin/time", "-f", "PIC_KO=%M", PY, "-c", code])
        out["temps"] += time.time() - t
        ko = re.search(r"PIC_KO=(\d+)", r.stderr)
        out["mo"] = max(out["mo"], int(ko.group(1)) / 1e3 if ko else float("nan"))
        out["alertes"][c] = alertes_jsonl(al)
    res["MCP-RachiDAR PCAP"] = out

    # --- Confrontation a la verite terrain
    lignes_cible = []
    totaux = {}
    for outil, out in res.items():
        tot = defaultdict(int)
        for c in CAPTURES:
            par_port = defaultdict(set)
            for a in out["alertes"][c]:
                p = a.get("client_port")
                if p is None:
                    tot["serveur"] += 1
                else:
                    par_port[str(p)].add(a["type"])
            par_cible = defaultdict(lambda: defaultdict(int))
            for l in etiq[c]:
                attendus = types(l["alertes_politique_attendues"])
                fp_marques = faux_positifs_marques(l)
                vrais = attendus - fp_marques
                obtenus = par_port.get(l["port_client"], set())
                s = par_cible[l["cible"]]
                s["vp"] += len(obtenus & vrais)
                s["fp"] += len(obtenus - vrais)
                s["fn"] += len(vrais - obtenus)
                s["flux"] += 1
            for cible, s in par_cible.items():
                lignes_cible.append((outil, cible, s["flux"], s["vp"], s["fp"], s["fn"]))
                for k in ("vp", "fp", "fn"):
                    tot[k] += s[k]
        tot["alertes"] = sum(len(out["alertes"][c]) for c in CAPTURES)
        totaux[outil] = (tot, out["temps"], out["mo"])

    print("## Par outil (4 captures, 48 flux étiquetés, avec politique)\n")
    print("| Outil | Alertes émises | VP (types) | FP (types) | FN (types) | "
          "Alertes de niveau serveur | Temps (s) | Pic mémoire (Mo) |")
    print("|---|---|---|---|---|---|---|---|")
    for outil, (tot, t, mo) in totaux.items():
        print(f"| {outil} | {tot['alertes']} | {tot['vp']} | {tot['fp']} | "
              f"{tot['fn']} | {tot['serveur']} | {t:.1f} | {mo:.0f} |")
    print("\n## Par outil et par cible (VP / FP / FN, en types d'alerte par flux)\n")
    cibles = sorted({l[1] for l in lignes_cible})
    outils = list(res)
    print("| Cible | Flux | " + " | ".join(outils) + " |")
    print("|---|---|" + "---|" * len(outils))
    for cible in cibles:
        cells, nflux = [], 0
        for o in outils:
            v = [l for l in lignes_cible if l[0] == o and l[1] == cible][0]
            nflux = v[2]
            cells.append(f"{v[3]} / {v[4]} / {v[5]}")
        print(f"| {cible} | {nflux} | " + " | ".join(cells) + " |")
    json.dump({"par_outil": {o: {"totaux": dict(t[0]), "temps_s": t[1],
                                 "pic_mo": t[2]} for o, t in totaux.items()},
               "par_cible": lignes_cible},
              open(os.path.join(SORTIE, "resultats.json"), "w"), indent=1)


if __name__ == "__main__":
    main()
