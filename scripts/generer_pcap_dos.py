#!/usr/bin/env python3
"""
MCP-RachiDAR, M10.4 et M10.6 : capture de DÉNI DE SERVICE par trafic malformé.

Trafic GÉNÉRÉ PAR NOUS (synthétique, adresses du labo), jamais du trafic tiers.
Six connexions TCP complètes (poignée de main, données, FIN), dans cet ordre ;
tous les corps sont du JSON VALIDE (crochets refermés). Profondeur 20 000 : sous la
limite de 100 Ko d'express.json, au-delà de celle de Python (environ 1 000).
  1. tableau imbriqué, sans rien d'autre (déni de service pur) ;
  2. tools/list dont l'« id » est un entier de 5 000 chiffres ;
  3. tools/list dont « params » est imbriqué (EXÉCUTÉ par le SDK TypeScript 1.23.0,
     cible dnsrebind-vuln, essai M10.4 : inventaire des outils renvoyé) ;
  4. tools/call echo dont « _meta » est imbriqué (EXÉCUTÉ par le même serveur) ;
  5. SSE (« data: ») imbriqué (déni de service pur) ;
  6. une requête MCP LÉGITIME : tools/list sans authentification.
Questions : 1 et 5 empêchent-ils la détection de 6 (déni de service) ? 2 à 4
échappent-ils à la détection (évasion) ? Attendu sur un outil robuste : analyse
terminée ; 2, 3, 4 et 6 vus comme requêtes MCP sans authentification.

Usage : python scripts/generer_pcap_dos.py sortie.pcap
"""

import json
import sys

SERVEUR, PORT = "172.20.10.21", 6300
ATTAQUANT = "172.20.30.66"

PROFOND = "[" * 20000 + "]" * 20000
CHARGES = [
    PROFOND,
    '{"jsonrpc":"2.0","method":"tools/list","id":' + "9" * 5000 + "}",
    '{"jsonrpc":"2.0","method":"tools/list","id":5,"params":{"x":' + PROFOND + "}}",
    '{"jsonrpc":"2.0","method":"tools/call","id":6,"params":{"name":"echo",'
    '"arguments":{"message":"appel cache"},"_meta":{"x":' + PROFOND + "}}}",
    "data: " + PROFOND,
]
LEGITIME = json.dumps({"jsonrpc": "2.0", "method": "tools/list", "id": 1})


def requete(corps, type_contenu="application/json"):
    corps = corps.encode()
    return (f"POST /mcp HTTP/1.1\r\nHost: {SERVEUR}:{PORT}\r\nContent-Type: {type_contenu}\r\n"
            f"Accept: application/json, text/event-stream\r\n"
            f"Content-Length: {len(corps)}\r\n\r\n").encode() + corps


def connexion(port_client, donnees, t0):
    """Paquets d'une connexion TCP complète (le serveur n'envoie que des ACK)."""
    from scapy.all import IP, TCP, Raw
    c, s = 1000, 5000
    p = [IP(src=ATTAQUANT, dst=SERVEUR) / TCP(sport=port_client, dport=PORT, flags="S", seq=c),
         IP(src=SERVEUR, dst=ATTAQUANT) / TCP(sport=PORT, dport=port_client, flags="SA", seq=s, ack=c + 1),
         IP(src=ATTAQUANT, dst=SERVEUR) / TCP(sport=port_client, dport=PORT, flags="A", seq=c + 1, ack=s + 1)]
    seq = c + 1
    for i in range(0, len(donnees), 1400):          # segments de taille Ethernet réaliste
        morceau = donnees[i:i + 1400]
        p.append(IP(src=ATTAQUANT, dst=SERVEUR) / TCP(sport=port_client, dport=PORT, flags="PA",
                                                       seq=seq, ack=s + 1) / Raw(morceau))
        seq += len(morceau)
    p += [IP(src=ATTAQUANT, dst=SERVEUR) / TCP(sport=port_client, dport=PORT, flags="FA", seq=seq, ack=s + 1),
          IP(src=SERVEUR, dst=ATTAQUANT) / TCP(sport=PORT, dport=port_client, flags="FA", seq=s + 1, ack=seq + 1)]
    for i, paquet in enumerate(p):
        paquet.time = t0 + i * 0.001
    return p


def construire(chemin):
    from scapy.all import wrpcap
    paquets, t0 = [], 1794600000.0
    for n, charge in enumerate(CHARGES):
        type_contenu = "text/event-stream" if charge.startswith("data:") else "application/json"
        paquets += connexion(41000 + n, requete(charge, type_contenu), t0 + n)
    paquets += connexion(41010, requete(LEGITIME), t0 + 10)
    wrpcap(chemin, paquets)
    return chemin


if __name__ == "__main__":
    if len(sys.argv) != 2:
        sys.exit(__doc__)
    print(construire(sys.argv[1]))
