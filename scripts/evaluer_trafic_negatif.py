#!/usr/bin/env python3
"""
MCP-SENTINEL : évaluation sur trafic NÉGATIF tiers (M4.4).

Vérité terrain : la capture tierce date d'avant la création de MCP
(novembre 2024). Elle ne contient aucun serveur MCP ; toute alerte MCP y est
un FAUX POSITIF. On mesure donc, par type et par sonde, le nombre de faux
positifs sur des données que nous n'avons pas produites.

Deux expériences :
  1. Trafic négatif seul : faux positifs bruts.
  2. Bruit : on insère les flux MCP réels du corpus DANS ce trafic de fond
     (concaténation en flux, octets inchangés), et on vérifie que la
     détection des vrais positifs reste identique, sans alerte parasite due
     au mélange.

Mémoire : la capture tierce est volumineuse ; tout est traité EN FLUX, jamais
chargé en entier (ni ici, ni dans la sonde PCAP depuis M4.3).

Usage :
  python3 scripts/evaluer_trafic_negatif.py \\
      donnees_tierces/ctu-normal-32/2017-05-02_normal.pcap
"""

import os
import struct
import sys
import tempfile
from collections import Counter

RACINE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path[:0] = [os.path.join(RACINE, "analyzer")]
import mcp_fingerprint as m   # noqa: E402

CORPUS = os.path.join(RACINE, "datasets", "mcp-sentinel-corpus-v1", "captures")


def _entete_et_records(chemin):
    """Générateur : (entête global, itérateur de records bruts), en flux."""
    f = open(chemin, "rb")
    entete = f.read(24)
    if entete[:4] != b"\xd4\xc3\xb2\xa1":
        raise ValueError(f"{chemin} : PCAP petit-boutiste microseconde attendu")

    def records():
        while True:
            th = f.read(16)
            if len(th) < 16:
                break
            s, u, n, o = struct.unpack("<IIII", th)
            corps = f.read(n)
            if len(corps) < n:
                break
            yield s, u, th, corps
        f.close()

    return entete, records()


def concatener_en_flux(fond, ajouts, sortie):
    """Écrit `fond` puis chaque capture d'`ajouts`, records décalés APRÈS le
    dernier horodatage du fond. Entièrement en flux (gros fichier de fond)."""
    entete, recs = _entete_et_records(fond)
    # Type de lien du fond (octets 20-24 de l'en-tête global). Toutes les
    # captures concaténées DOIVENT partager le même, sinon le fichier résultant
    # est incohérent (des octets Ethernet lus comme de l'IP brut, par exemple).
    lien_fond = entete[20:24]
    dernier = 0
    with open(sortie, "wb") as g:
        g.write(entete)
        for s, u, th, corps in recs:
            dernier = max(dernier, s)
            g.write(th)
            g.write(corps)
        t0 = dernier + 1
        for cap in ajouts:
            e_cap, rc = _entete_et_records(cap)
            if e_cap[20:24] != lien_fond:
                raise ValueError(
                    f"{cap} : type de lien incompatible avec le fond "
                    "(concaténation refusée pour ne pas corrompre la capture)")
            rc = list(rc)
            base = rc[0][0] if rc else 0
            for s, u, th, corps in rc:
                _s, _u, n, o = struct.unpack("<IIII", th)
                g.write(struct.pack("<IIII", t0 + (s - base), u, n, o))
                g.write(corps)
            t0 += (rc[-1][0] - base) + 1 if rc else 0


def compter(chemin, politique=None):
    sortie = tempfile.mktemp(suffix=".jsonl")
    open(sortie, "w").close()
    rap = m.analyser_pcap(chemin, chemin_log=sortie, politique=politique)
    c = Counter(a["type"] for a in rap["alertes"])
    return rap["resume"]["serveurs_mcp_detectes"], c


def main():
    if len(sys.argv) < 2:
        print(__doc__, file=sys.stderr)
        sys.exit(2)
    fond = sys.argv[1]
    if not os.path.exists(fond):
        print(f"[ERREUR] capture tierce absente : {fond}\n"
              "Lancez d'abord scripts/telecharger_trafic_negatif.sh", file=sys.stderr)
        sys.exit(1)

    print("## Expérience 1 : trafic négatif seul (aucun serveur MCP attendu)\n")
    n, c = compter(fond)
    print(f"Serveurs MCP détectés : {n} (attendu 0)")
    print(f"Faux positifs par type : {dict(c) or 'aucun'}")
    total = sum(c.values())
    print(f"Faux positifs totaux : {total}\n")

    print("## Expérience 2 : flux MCP réels du corpus noyés dans le fond\n")
    captures = [os.path.join(CORPUS, x) for x in sorted(os.listdir(CORPUS))]
    melange = tempfile.mktemp(suffix=".pcap")
    concatener_en_flux(fond, captures, melange)
    n2, c2 = compter(melange)
    os.remove(melange)
    # Les vrais positifs du corpus doivent rester présents.
    attendus = {"AUTH_ABSENTE", "INVENTAIRE_OUTILS_EXPOSE", "REBINDING_DNS",
                "DESYNC_EN_TETE_CORPS"}
    print(f"Serveurs MCP détectés dans le mélange : {n2}")
    print(f"Alertes par type : {dict(c2)}")
    manquants = attendus - set(c2)
    print(f"Classes attendues manquantes : {manquants or 'aucune'}")
    # L'écart de faux positifs doit être exactement les alertes du corpus.
    print("\n(Comparer à l'expérience 1 : l'augmentation par type doit "
          "correspondre aux alertes du corpus, sans classe nouvelle.)")


if __name__ == "__main__":
    main()
