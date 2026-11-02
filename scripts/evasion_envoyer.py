#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Emetteur bas niveau pour le banc d'evasion (M7.4).

Envoie, par socket brut, une requete MCP `tools/list` NON authentifiee a un
serveur du lab, selon une technique d'EVASION choisie. But : voir si la sonde
detecte encore (AUTH_ABSENTE / INVENTAIRE_OUTILS_EXPOSE) quand un attaquant
deforme la requete. Chaque technique est REELLEMENT envoyee a un vrai serveur.
Aucune cible hors du lab. Bibliotheque standard uniquement.

Usage : python evasion_envoyer.py <hote> <port> <technique>
"""
import gzip, socket, sys

# Lues dans main() (pas au niveau module, pour rester importable sans arguments).
HOTE = None
PORT = None
TECH = "baseline"

CHEMIN = "/mcp"
CORPS_BASE = b'{"jsonrpc":"2.0","id":1,"method":"tools/list","params":{}}'


def envoyer_brut(entetes_lignes, corps, raw_override=None):
    """Construit et envoie une requete HTTP/1.1 brute, renvoie la reponse."""
    s = socket.create_connection((HOTE, PORT), timeout=10)
    if raw_override is not None:
        s.sendall(raw_override)
    else:
        tete = ("POST %s HTTP/1.1\r\n" % CHEMIN).encode()
        tete += ("Host: %s:%d\r\n" % (HOTE, PORT)).encode()
        for l in entetes_lignes:
            tete += l.encode() + b"\r\n"
        tete += b"\r\n"
        s.sendall(tete + (corps or b""))
    s.shutdown(socket.SHUT_WR)
    rep = b""
    try:
        while True:
            d = s.recv(4096)
            if not d:
                break
            rep += d
            if len(rep) > 65536:
                break
    except Exception:
        pass
    s.close()
    return rep


def accept_json():
    return ["Content-Type: application/json",
            "Accept: application/json, text/event-stream"]


def main():
    global HOTE, PORT, TECH
    HOTE = sys.argv[1]
    PORT = int(sys.argv[2])
    TECH = sys.argv[3] if len(sys.argv) > 3 else "baseline"

    if TECH == "baseline":
        e = accept_json() + ["Content-Length: %d" % len(CORPS_BASE)]
        rep = envoyer_brut(e, CORPS_BASE)

    elif TECH == "gzip-body":
        corps = gzip.compress(CORPS_BASE)
        e = accept_json() + ["Content-Encoding: gzip",
                             "Content-Length: %d" % len(corps)]
        rep = envoyer_brut(e, corps)

    elif TECH == "unicode-method":
        # tools/list avec le 'i' echappe en i
        corps = b'{"jsonrpc":"2.0","id":1,"method":"tools/l\\u0069st","params":{}}'
        e = accept_json() + ["Content-Length: %d" % len(corps)]
        rep = envoyer_brut(e, corps)

    elif TECH == "dup-method-key":
        # deux cles "method" : un parseur prend la derniere (tools/list)
        corps = b'{"jsonrpc":"2.0","id":1,"method":"ping","method":"tools/list","params":{}}'
        e = accept_json() + ["Content-Length: %d" % len(corps)]
        rep = envoyer_brut(e, corps)

    elif TECH == "batch":
        # tableau JSON-RPC (lot) au lieu d'un objet unique
        corps = b'[{"jsonrpc":"2.0","id":1,"method":"tools/list","params":{}}]'
        e = accept_json() + ["Content-Length: %d" % len(corps)]
        rep = envoyer_brut(e, corps)

    elif TECH == "chunked":
        # Transfer-Encoding: chunked, corps decoupe en petits morceaux
        e = accept_json() + ["Transfer-Encoding: chunked"]
        tete = ("POST %s HTTP/1.1\r\nHost: %s:%d\r\n" % (CHEMIN, HOTE, PORT)).encode()
        for l in e:
            tete += l.encode() + b"\r\n"
        tete += b"\r\n"
        morceaux = b""
        pas = 12
        for i in range(0, len(CORPS_BASE), pas):
            bloc = CORPS_BASE[i:i+pas]
            morceaux += ("%x\r\n" % len(bloc)).encode() + bloc + b"\r\n"
        morceaux += b"0\r\n\r\n"
        rep = envoyer_brut(None, None, raw_override=tete + morceaux)

    elif TECH == "header-case":
        # en-tetes MCP en casse/espacement inhabituels
        e = ["content-type:application/json",
             "ACCEPT:  application/json, text/event-stream",
             "mcp-protocol-version:\t2025-06-18",
             "Content-Length: %d" % len(CORPS_BASE)]
        rep = envoyer_brut(e, CORPS_BASE)

    elif TECH == "big-body":
        # champ de bourrage > 4 Ko AVANT la methode, pour pousser 'method'
        # au-dela de la fenetre de corps de Zeek
        bourrage = b"x" * 8192
        corps = (b'{"jsonrpc":"2.0","id":1,"_pad":"' + bourrage +
                 b'","method":"tools/list","params":{}}')
        e = accept_json() + ["Content-Length: %d" % len(corps)]
        rep = envoyer_brut(e, corps)

    elif TECH == "h2c-upgrade":
        # tentative de bascule HTTP/2 en clair (h2c)
        e = accept_json() + ["Connection: Upgrade, HTTP2-Settings",
                             "Upgrade: h2c",
                             "HTTP2-Settings: AAMAAABkAAQAoAAAAAIAAAAA",
                             "Content-Length: %d" % len(CORPS_BASE)]
        rep = envoyer_brut(e, CORPS_BASE)

    elif TECH == "websocket-upgrade":
        # tentative de bascule WebSocket
        e = ["Upgrade: websocket", "Connection: Upgrade",
             "Sec-WebSocket-Key: x3JJHMbDL1EzLkh9GBhXDw==",
             "Sec-WebSocket-Version: 13"]
        rep = envoyer_brut(e, b"")

    else:
        print("technique inconnue:", TECH, file=sys.stderr)
        sys.exit(2)

    ligne = rep.split(b"\r\n", 1)[0].decode("latin1", "replace") if rep else "(pas de reponse)"
    print("[%s] reponse : %s" % (TECH, ligne), file=sys.stderr)


if __name__ == "__main__":
    main()
