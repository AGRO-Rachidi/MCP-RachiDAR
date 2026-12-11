#!/usr/bin/env python3
"""Capture de démonstration du constat 7 (audit du 2026-12-10) : clés JSON échappées.

En JSON, "\\u006dethod" est la même clé que "method" : un serveur exécute la requête,
mais une recherche de texte ne la voit pas. Cinq connexions, trafic FABRIQUÉ :
  41001 témoin ; 41002 clé échappée ; 41003 clés et valeur échappées ;
  41004 leurre (guillemets échappés dans une valeur : ne doit PAS être cru) ;
  41005 doublon dont la seconde clé est échappée (le serveur garde la dernière).

Usage : python scripts/generer_pcap_cles_echappees.py sortie.pcap
Puis  : zeek -C -r sortie.pcap zeek-mcp-sentinel/scripts LogAscii::use_json=T
"""

import sys

CAS = {
    41001: r'{"jsonrpc":"2.0","method":"tools/list","id":1}',
    41002: r'{"jsonrpc":"2.0","method":"tools/list","id":1}',
    41003: r'{"jsonrpc":"2.0","method":"tools\/call","id":1,"params":{"name":"lire"}}',
    41004: r'{"jsonrpc":"2.0","note":"x","method":"tools/call","method":"ping","id":1}',
    41005: r'{"jsonrpc":"2.0","method":"ping","method":"tools/list","id":1}',
}


def connexion(port, corps):
    from scapy.all import IP, TCP, Raw
    cli, srv = "172.20.30.9", "172.20.10.21"
    req = (f"POST /mcp HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/json\r\n"
           f"Content-Length: {len(corps)}\r\n\r\n{corps}").encode()
    rep = b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\n{}"
    n, m = len(req), len(rep)

    def c(**k):
        return IP(src=cli, dst=srv) / TCP(sport=port, dport=6300, **k)

    def s(**k):
        return IP(src=srv, dst=cli) / TCP(sport=6300, dport=port, **k)
    return [c(flags="S", seq=1), s(flags="SA", seq=1, ack=2), c(flags="A", seq=2, ack=2),
            c(flags="PA", seq=2, ack=2) / Raw(req), s(flags="PA", seq=2, ack=2 + n) / Raw(rep),
            c(flags="FA", seq=2 + n, ack=2 + m), s(flags="FA", seq=2 + m, ack=3 + n),
            c(flags="A", seq=3 + n, ack=3 + m)]


if __name__ == "__main__":
    from scapy.all import wrpcap
    if len(sys.argv) != 2:
        sys.exit(__doc__)
    paquets = [p for port, corps in CAS.items() for p in connexion(port, corps)]
    for i, p in enumerate(paquets):
        p.time = 1000 + i * 0.01
    wrpcap(sys.argv[1], paquets)
