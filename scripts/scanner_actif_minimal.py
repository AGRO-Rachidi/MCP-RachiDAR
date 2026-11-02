#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Scanner MCP ACTIF minimal, pour la validation reelle de l'ephemerite (7B.1).

Meme principe que `snyk-agent-scan inspect` (M7.2) : on se CONNECTE a chaque
serveur connu, on envoie `initialize` puis `tools/list`, et l'on note si le
serveur a repondu avec un inventaire d'outils. Pourquoi ne pas reutiliser
snyk-agent-scan ici : le reseau du labo n'est pas isole d'Internet et l'outil
Snyk peut contacter son service ; on veut rester 100 % local, et leger (la
machine du labo est instable). Bibliotheque standard uniquement.

Un passage : toutes les adresses en parallele (fils), delai d'attente court.
Sortie : une ligne JSON par adresse sur stdout.
Usage : python scanner_actif_minimal.py <ip:port> [<ip:port> ...]
"""
import json, socket, sys, threading, time

TIMEOUT = 2.0
INIT = (b'{"jsonrpc":"2.0","id":1,"method":"initialize","params":'
        b'{"protocolVersion":"2025-06-18","capabilities":{},'
        b'"clientInfo":{"name":"scanner-actif-minimal","version":"1.0"}}}')
LISTE = b'{"jsonrpc":"2.0","id":2,"method":"tools/list","params":{}}'


def poster(ip, port, corps):
    """POST /mcp brut ; renvoie (code_http, corps_reponse) ou leve une exception."""
    s = socket.create_connection((ip, port), timeout=TIMEOUT)
    s.settimeout(TIMEOUT)
    tete = (f"POST /mcp HTTP/1.1\r\nHost: {ip}:{port}\r\n"
            "Content-Type: application/json\r\n"
            "Accept: application/json, text/event-stream\r\n"
            f"Content-Length: {len(corps)}\r\nConnection: close\r\n\r\n").encode()
    s.sendall(tete + corps)
    rep = b""
    try:
        while True:
            d = s.recv(4096)
            if not d:
                break
            rep += d
    except socket.timeout:
        pass
    s.close()
    ligne = rep.split(b"\r\n", 1)[0].decode("latin1", "replace")
    code = int(ligne.split()[1]) if ligne.startswith("HTTP/") else 0
    return code, rep


def sonder(cible, resultats):
    ip, port = cible.rsplit(":", 1)
    t = time.time()
    r = {"cible": cible, "ts": t, "joignable": False, "outils": False,
         "erreur": None}
    try:
        poster(ip, int(port), INIT)
        r["joignable"] = True
        code, rep = poster(ip, int(port), LISTE)
        r["code_tools_list"] = code
        # Detection active = le serveur a livre un inventaire d'outils.
        r["outils"] = code == 200 and b'"tools"' in rep
    except Exception as e:
        r["erreur"] = type(e).__name__
    resultats.append(r)


def main():
    resultats = []
    fils = [threading.Thread(target=sonder, args=(c, resultats))
            for c in sys.argv[1:]]
    for f in fils:
        f.start()
    for f in fils:
        f.join()
    for r in sorted(resultats, key=lambda x: x["cible"]):
        print(json.dumps(r))


if __name__ == "__main__":
    main()
