#!/usr/bin/env python3
"""
Génère tests/fixtures/negatif_synthetique.pcap : trafic HTTP banal NON-MCP
(forgé, encapsulation Ethernet comme les vraies captures), pour un test de
non-régression « zéro faux positif ».

Honnêteté : ce trafic est FABRIQUÉ (scapy, horodatages fixes). Ce n'est PAS la
mesure de faux positifs sur trafic tiers de M4.4 (celle-ci utilise une capture
réelle, voir docs/EVALUATION.md) ; c'est un garde-fou reproductible en CI qui
vérifie que du HTTP ordinaire (pages web, API JSON non JSON-RPC) ne déclenche
aucune alerte MCP.
"""
import sys
from scapy.all import Ether, IP, TCP, Raw, wrpcap

ORIG, SERV = "10.9.9.9", "10.9.9.1"


def flux(sport, requete, reponse, t0):
    # Poignée de main minimale puis requête/réponse, horodatages fixes.
    paquets = []
    syn = Ether() / IP(src=ORIG, dst=SERV) / TCP(sport=sport, dport=80, flags="S", seq=0)
    syn.time = t0
    paquets.append(syn)
    req = Ether() / IP(src=ORIG, dst=SERV) / TCP(sport=sport, dport=80, flags="PA", seq=1) / Raw(requete)
    req.time = t0 + 0.01
    paquets.append(req)
    rep = Ether() / IP(src=SERV, dst=ORIG) / TCP(sport=80, dport=sport, flags="PA", seq=1) / Raw(reponse)
    rep.time = t0 + 0.02
    paquets.append(rep)
    fin = Ether() / IP(src=ORIG, dst=SERV) / TCP(sport=sport, dport=80, flags="FA", seq=1 + len(requete))
    fin.time = t0 + 0.03
    paquets.append(fin)
    return paquets


def main():
    sortie = sys.argv[1] if len(sys.argv) > 1 else "tests/fixtures/negatif_synthetique.pcap"
    p = []
    # Page web ordinaire.
    p += flux(40001,
              "GET /index.html HTTP/1.1\r\nHost: www.exemple.invalid\r\n\r\n",
              "HTTP/1.1 200 OK\r\nContent-Length: 13\r\n\r\n<html></html>", 1_700_000_000)
    # API JSON classique (PAS du JSON-RPC MCP) : ne doit rien déclencher.
    corps = '{"user":"alice","action":"login"}'
    p += flux(40002,
              "POST /api/login HTTP/1.1\r\nHost: api.exemple.invalid\r\n"
              f"Content-Type: application/json\r\nContent-Length: {len(corps)}\r\n\r\n{corps}",
              "HTTP/1.1 200 OK\r\nContent-Length: 15\r\n\r\n{\"ok\":true}", 1_700_000_001)
    # JSON-RPC mais méthode NON-MCP (ex. un service RPC quelconque).
    corps2 = '{"jsonrpc":"2.0","id":1,"method":"compte.solde","params":{}}'
    p += flux(40003,
              "POST /rpc HTTP/1.1\r\nHost: banque.exemple.invalid\r\n"
              f"Content-Type: application/json\r\nContent-Length: {len(corps2)}\r\n\r\n{corps2}",
              "HTTP/1.1 200 OK\r\nContent-Length: 12\r\n\r\n{\"solde\":0}", 1_700_000_002)
    wrpcap(sortie, p)
    print(f"{len(p)} paquets écrits dans {sortie}")


if __name__ == "__main__":
    main()
