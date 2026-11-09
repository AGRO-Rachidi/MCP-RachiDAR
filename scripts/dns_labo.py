#!/usr/bin/env python3
"""
Serveur DNS minimal DU LABORATOIRE (M9.2), bibliothèque standard seulement.

Répond « A » pour une liste fixe de noms simulés (noms réels du registre MCP,
qui pointent ici vers un conteneur du labo), « NXDOMAIN » pour tout le reste.
Il ne RELAIE JAMAIS une question vers un autre serveur : aucun nom ne peut
sortir du laboratoire par lui. Usage : python dns_labo.py <ip> nom1 nom2 ...
"""

import socket
import struct
import sys


def nom_question(paquet, pos=12):
    etiquettes = []
    while paquet[pos]:
        n = paquet[pos]
        etiquettes.append(paquet[pos + 1:pos + 1 + n].decode("ascii", "replace"))
        pos += 1 + n
    return ".".join(etiquettes).lower(), pos + 1


def repondre(paquet, table):
    ident, _drapeaux, qd = struct.unpack(">HHH", paquet[:6])
    if qd != 1:
        return None
    nom, pos = nom_question(paquet)
    qtype, qclasse = struct.unpack(">HH", paquet[pos:pos + 4])
    question = paquet[12:pos + 4]
    ip = table.get(nom)
    if ip and qtype == 1:                       # A connu
        reponse = b"\xc0\x0c" + struct.pack(">HHIH", 1, 1, 60, 4) + socket.inet_aton(ip)
        return struct.pack(">HHHHHH", ident, 0x8180, 1, 1, 0, 0) + question + reponse
    rcode = 0 if ip else 3                      # nom connu sans IPv6 : vide ; sinon NXDOMAIN
    return struct.pack(">HHHHHH", ident, 0x8180 | rcode, 1, 0, 0, 0) + question


def main():
    ip, noms = sys.argv[1], sys.argv[2:]
    table = {n.lower().rstrip("."): ip for n in noms}
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.bind(("0.0.0.0", 53))
    while True:
        paquet, adr = s.recvfrom(512)
        try:
            r = repondre(paquet, table)
        except (struct.error, IndexError):
            continue                            # paquet malformé : ignoré
        if r:
            s.sendto(r, adr)


if __name__ == "__main__":
    main()
