#!/usr/bin/env python3
"""
MCP-SENTINEL : fusion de plusieurs captures PCAP en une seule, par horodatage.

Pourquoi : la capture se fait sans sudo, en attachant un conteneur tcpdump à
l'espace réseau de CHAQUE cible. On obtient donc un fichier par cible. Pour
fournir un PCAP de démonstration unique, on les fusionne dans l'ordre
chronologique, exactement comme le ferait `mergecap` (Wireshark).

Pourquoi ne pas utiliser mergecap ou scapy : mergecap imposerait d'installer
Wireshark, et scapy réécrit les paquets qu'il relit. Le format PCAP classique
est simple (un en-tête global de 24 octets puis des enregistrements
"en-tête de 16 octets + données") : la bibliothèque standard suffit, et les
octets des paquets sont recopiés tels quels, sans aucune modification.

Usage :
  python3 scripts/fusionner_pcap.py sortie.pcap entree1.pcap entree2.pcap ...
"""

import struct
import sys


def lire_pcap(chemin):
    """Renvoie (en_tete_global, liste de (ts_sec, ts_usec, enregistrement))."""
    with open(chemin, "rb") as f:
        donnees = f.read()
    if len(donnees) < 24:
        raise ValueError(f"{chemin} : fichier trop court pour être un PCAP")
    magie = donnees[:4]
    # Le nombre magique dit l'ordre des octets (petit ou grand boutiste).
    # On n'accepte que la précision microseconde classique écrite par tcpdump.
    if magie == b"\xd4\xc3\xb2\xa1":
        ordre = "<"
    elif magie == b"\xa1\xb2\xc3\xd4":
        ordre = ">"
    else:
        raise ValueError(f"{chemin} : format non pris en charge (pcapng ou ns ?)")
    en_tete = donnees[:24]
    enregistrements = []
    pos = 24
    while pos + 16 <= len(donnees):
        ts_sec, ts_usec, incl_len, _orig_len = struct.unpack(
            ordre + "IIII", donnees[pos:pos + 16])
        fin = pos + 16 + incl_len
        if fin > len(donnees):
            # Dernier paquet tronqué (capture interrompue) : on l'ignore
            # plutôt que d'écrire un fichier corrompu.
            break
        enregistrements.append((ts_sec, ts_usec, donnees[pos:fin]))
        pos = fin
    return en_tete, ordre, enregistrements


def fusionner(sortie, entrees):
    en_tete_ref, ordre_ref, lien_ref = None, None, None
    tous = []
    for chemin in entrees:
        en_tete, ordre, enregs = lire_pcap(chemin)
        lien = struct.unpack(ordre + "I", en_tete[20:24])[0]
        if en_tete_ref is None:
            en_tete_ref, ordre_ref, lien_ref = en_tete, ordre, lien
        elif (ordre, lien) != (ordre_ref, lien_ref):
            # Mélanger deux types de lien (Ethernet et autre) donnerait un
            # fichier illisible : on refuse explicitement.
            raise ValueError(f"{chemin} : ordre d'octets ou type de lien différent")
        tous.extend(enregs)
    # Tri stable par horodatage : à égalité, l'ordre d'origine est conservé.
    tous.sort(key=lambda e: (e[0], e[1]))
    with open(sortie, "wb") as f:
        f.write(en_tete_ref)
        for _s, _u, enreg in tous:
            f.write(enreg)
    return len(tous)


if __name__ == "__main__":
    if len(sys.argv) < 3:
        print(__doc__, file=sys.stderr)
        sys.exit(2)
    n = fusionner(sys.argv[1], sys.argv[2:])
    print(f"[fusion] {n} paquets écrits dans {sys.argv[1]}", file=sys.stderr)
