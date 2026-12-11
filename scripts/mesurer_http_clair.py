#!/usr/bin/env python3
"""
MCP-RachiDAR : part de HTTP EN CLAIR dans une capture (M5.3).

Pourquoi : la sonde ne peut inspecter que le HTTP en clair (le TLS lui cache
en-têtes et corps). Pour interpréter une mesure de faux positifs sur une
capture tierce, il faut savoir quelle PART de cette capture est du HTTP clair
(la seule où une alerte MCP serait possible) et quelle part est chiffrée.

Ce script lit le PCAP EN FLUX (bibliothèque standard seulement, mémoire bornée
par le nombre de flux) et classe chaque flux TCP d'après ses premiers octets de
charge utile :
  - "http_clair" : une ligne de requête (GET/POST/... HTTP/1.x) ou une réponse
    (HTTP/1.x ...) apparaît en tête de charge utile ;
  - "tls"        : la charge utile commence par un enregistrement TLS
    (0x16 0x03 ..., handshake) ;
  - "autre"      : tout le reste (y compris UDP, non-IPv4, flux sans charge
    utile vue).
On rapporte, pour chaque classe, le nombre de FLUX et le total d'OCTETS, et la
part du HTTP clair. Les octets comptés sont ceux des paquets capturés (taille
sur le lien), pas seulement la charge applicative.

Usage : python3 scripts/mesurer_http_clair.py <capture.pcap>
"""

import struct
import sys

METHODES = (b"GET ", b"POST ", b"PUT ", b"HEAD ", b"DELETE ", b"OPTIONS ",
            b"PATCH ", b"TRACE ", b"CONNECT ")


def classer_charge(charge):
    """Classe une charge utile TCP d'après ses premiers octets."""
    if not charge:
        return None  # pas d'indice : ne pas trancher ce flux sur ce paquet
    if charge.startswith(b"HTTP/1.") or charge.startswith(METHODES):
        return "http_clair"
    # Enregistrement TLS : type=0x16 (handshake) puis version 0x03 0x0x.
    if len(charge) >= 3 and charge[0] == 0x16 and charge[1] == 0x03:
        return "tls"
    return "autre"


def lire_pcap_flux(chemin):
    """Génère (tuple_flux, longueur_paquet, charge_tcp) pour chaque paquet TCP.

    Lecture par blocs, sans charger tout le fichier : seul l'en-tête de chaque
    enregistrement (16 octets) puis ses données sont lus à la demande.
    """
    with open(chemin, "rb") as f:
        entete = f.read(24)
        if len(entete) < 24:
            raise ValueError("fichier trop court pour un PCAP")
        magie = entete[:4]
        if magie in (b"\xd4\xc3\xb2\xa1", b"\x4d\x3c\xb2\xa1"):
            fin = "<"
        elif magie in (b"\xa1\xb2\xc3\xd4", b"\xa1\xb2\x3c\x4d"):
            fin = ">"
        else:
            raise ValueError("magie PCAP inconnue : %r" % magie)
        while True:
            enr = f.read(16)
            if len(enr) < 16:
                break
            _ts_s, _ts_u, incl, _orig = struct.unpack(fin + "IIII", enr)
            pkt = f.read(incl)
            if len(pkt) < incl:
                break
            yield pkt


def analyser(chemin):
    classe_par_flux = {}        # tuple_flux -> classe décidée (sur 1er indice)
    octets = {"http_clair": 0, "tls": 0, "autre": 0}
    total_octets = 0
    total_paquets = 0
    for pkt in lire_pcap_flux(chemin):
        total_paquets += 1
        n = len(pkt)
        total_octets += n
        # Ethernet (14) + IPv4 ?
        if len(pkt) < 14 + 20 or pkt[12:14] != b"\x08\x00":
            octets["autre"] += n
            continue
        ihl = (pkt[14] & 0x0f) * 4
        proto = pkt[14 + 9]
        if proto != 6 or len(pkt) < 14 + ihl + 20:   # 6 = TCP
            octets["autre"] += n
            continue
        ip_src = pkt[14 + 12:14 + 16]
        ip_dst = pkt[14 + 16:14 + 20]
        tcp = 14 + ihl
        sport = struct.unpack(">H", pkt[tcp:tcp + 2])[0]
        dport = struct.unpack(">H", pkt[tcp + 2:tcp + 4])[0]
        data_off = (pkt[tcp + 12] >> 4) * 4
        charge = pkt[tcp + data_off:]
        # Flux non orienté (mêmes deux extrémités dans les deux sens).
        a, b = (ip_src, sport), (ip_dst, dport)
        flux = (a, b) if a <= b else (b, a)
        cls = classe_par_flux.get(flux)
        if cls is None:
            cls = classer_charge(charge)
            if cls is not None:
                classe_par_flux[flux] = cls
        # Octets attribués à la classe connue du flux, sinon "autre" en attendant.
        octets[cls if cls in octets else "autre"] += n
    # Comptage des flux par classe (les flux jamais classés = "autre").
    flux_par_classe = {"http_clair": 0, "tls": 0, "autre": 0}
    for c in classe_par_flux.values():
        flux_par_classe[c] += 1
    return total_paquets, total_octets, octets, flux_par_classe, len(classe_par_flux)


def main():
    if len(sys.argv) != 2:
        print("usage: python3 scripts/mesurer_http_clair.py <capture.pcap>", file=sys.stderr)
        sys.exit(2)
    paquets, total, octets, flux, flux_total = analyser(sys.argv[1])
    print(f"Capture : {sys.argv[1]}")
    print(f"Paquets : {paquets:,}")
    print(f"Octets totaux : {total:,} ({total/1e6:.1f} Mo)")
    print(f"Flux TCP classés : {flux_total:,}")
    print()
    print("| Classe | Flux | Octets | Part des octets |")
    print("|--------|------|--------|-----------------|")
    for c in ("http_clair", "tls", "autre"):
        part = (octets[c] / total * 100) if total else 0
        print(f"| {c} | {flux[c]:,} | {octets[c]:,} | {part:.1f} % |")


if __name__ == "__main__":
    main()
