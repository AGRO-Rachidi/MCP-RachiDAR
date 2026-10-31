#!/usr/bin/env python3
"""
Génère le PCAP SYNTHÉTIQUE (forgé) tests/fixtures/demo-mcp_synthetique.pcap.

Honnêteté : ce trafic est FABRIQUÉ par ce script (paquets forgés avec scapy
sur l'interface de bouclage 127.0.0.1), il n'est PAS capturé depuis les
conteneurs cibles réels. Il sert de fixture déterministe et légère (quelques
paquets) pour la démonstration et la non-régression, avec des horodatages
fixes pour que les sorties soient rejouables à l'identique.

Pour le régénérer :
  python3 tests/fixtures/generer_pcap_synthetique.py tests/fixtures/demo-mcp_synthetique.pcap

Contenu (6 paquets) :
  1. initialize sans auth, Host cohérent      -> AUTH_ABSENTE + AGENT_CONNECTE
  2. tools/list sans auth                      -> AUTH_ABSENTE + INVENTAIRE
  3. réponse tools/list avec 2 outils          -> OUTIL_EXPOSE x2
  4. tools/call sans auth                       -> AUTH_ABSENTE + OUTIL_INVOQUE
  5. initialize Host usurpé + auth              -> REBINDING_DNS seul
  6. tools/call authentifié, Host cohérent      -> aucune alerte (cas bénin)
"""
import sys
from scapy.all import IP, TCP, Raw, wrpcap

SRV_PORT = 6300
CLI_PORT = 54321


def requete(host, corps, auth=None):
    lignes = ["POST /mcp HTTP/1.1", f"Host: {host}",
              "Content-Type: application/json",
              "Accept: application/json, text/event-stream"]
    if auth:
        lignes.append(auth)
    return ("\r\n".join(lignes) + "\r\n\r\n" + corps).encode()


def reponse(corps):
    tete = "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n"
    return (tete + corps).encode()


def c2s(payload):  # client vers serveur
    return IP(src="127.0.0.1", dst="127.0.0.1") / \
        TCP(sport=CLI_PORT, dport=SRV_PORT, flags="PA") / Raw(load=payload)


def s2c(payload):  # serveur vers client
    return IP(src="127.0.0.1", dst="127.0.0.1") / \
        TCP(sport=SRV_PORT, dport=CLI_PORT, flags="PA") / Raw(load=payload)


# initialize MCP réaliste : un vrai initialize MCP porte TOUJOURS
# protocolVersion (ce qui le distingue d'un initialize LSP, qui partage le nom
# de méthode mais n'a pas ce champ ; voir le garde-fou M6.3 est_requete_mcp).
init = '{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","clientInfo":{"name":"demo-agent","version":"1.0"}}}'
tlist = '{"jsonrpc":"2.0","id":2,"method":"tools/list","params":{}}'
tcall = '{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"read_query","arguments":{"query":"SELECT 1"}}}'
tlist_resp = '{"jsonrpc":"2.0","id":2,"result":{"tools":[{"name":"read_query","description":"SQL"},{"name":"create_schema","description":"admin"}]}}'

paquets = [
    c2s(requete("127.0.0.1:6300", init)),
    c2s(requete("127.0.0.1:6300", tlist)),
    s2c(reponse(tlist_resp)),
    c2s(requete("127.0.0.1:6300", tcall)),
    c2s(requete("attacker.evil.com", init, auth="Authorization: Bearer t")),
    c2s(requete("127.0.0.1:6300", tcall, auth="Authorization: Bearer ok")),
]

# Horodatages déterministes (sinon le temps courant casse la reproductibilité).
t0 = 1_760_000_000.0
for i, p in enumerate(paquets):
    p.time = t0 + i

if __name__ == "__main__":
    sortie = sys.argv[1] if len(sys.argv) > 1 else "tests/fixtures/demo-mcp_synthetique.pcap"
    wrpcap(sortie, paquets)
    print(f"{len(paquets)} paquets écrits dans {sortie}")
