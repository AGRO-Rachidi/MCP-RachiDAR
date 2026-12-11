#!/usr/bin/env python3
"""
MCP-SENTINEL, M10.2 : intermédiaire LIMITÉ entre le tableau de bord et Docker.

Avant M10.2, le tableau de bord appelait lui-même le démon Docker de l'hôte
(docker.from_env()), ce qui équivaut à un accès administrateur : une faille du
tableau de bord donnait la machine. Désormais, le tableau de bord n'importe plus
la bibliothèque Docker ; il envoie ses demandes à ce programme séparé, qui
n'accepte QUE :
  {"action": "ping"}
  {"action": "arreter", "conteneur": "<nom>"}  nom présent dans la liste autorisée
    (valeurs de MAPPING_CONTENEURS, dashboard/config.py : cibles du laboratoire)
Socket Unix lisible et inscriptible par son seul propriétaire (droits 600), ou, si la
variable MCP_INTERMEDIAIRE_GROUPE nomme un groupe, par ce groupe aussi (660) : c'est ce
qui permet au tableau de bord de tourner sous un COMPTE SÉPARÉ, sans accès à Docker.
message d'une ligne JSON borné à 1 024 octets, une demande par connexion,
chaque demande journalisée.

Usage : python dashboard/intermediaire_docker.py   (socket : MCP_INTERMEDIAIRE_SOCKET,
        défaut run/intermediaire-docker.sock à la racine du dépôt)
"""

import json
import os
import socket
import sys
from datetime import datetime, timezone
from pathlib import Path

RACINE = Path(__file__).resolve().parent.parent
SOCKET_DEFAUT = str(RACINE / "run" / "intermediaire-docker.sock")
TAILLE_MAX = 1024


def chemin_socket():
    return os.environ.get("MCP_INTERMEDIAIRE_SOCKET", SOCKET_DEFAUT)


def autorises():
    sys.path.insert(0, str(Path(__file__).resolve().parent))
    from config import MAPPING_CONTENEURS
    return set(MAPPING_CONTENEURS.values())


def traiter(demande, liste, client_docker):
    """Réponse à UNE demande déjà décodée. Fonction pure côté décision : tout ce
    qui n'est pas explicitement permis est refusé."""
    if not isinstance(demande, dict):
        return {"succes": False, "message": "demande invalide"}
    action = demande.get("action")
    if action == "ping":
        return {"succes": True, "message": "pong"}
    if action == "arreter":
        nom = demande.get("conteneur")
        if not isinstance(nom, str) or nom not in liste:
            return {"succes": False, "message": "conteneur non autorisé"}
        try:
            client_docker.containers.get(nom).stop(timeout=5)
            return {"succes": True, "message": f"conteneur {nom} arrêté"}
        except Exception as e:             # noqa: BLE001 (message générique au client)
            print(f"[intermédiaire] échec sur {nom} : {type(e).__name__}", file=sys.stderr)
            return {"succes": False, "message": f"échec de l'arrêt de {nom}"}
    return {"succes": False, "message": "action non autorisée"}


def demander(demande, chemin=None, delai=10.0):
    """Côté tableau de bord : envoie une demande, rend la réponse (ou une erreur)."""
    try:
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as s:
            s.settimeout(delai)
            s.connect(chemin or chemin_socket())
            s.sendall(json.dumps(demande).encode()[:TAILLE_MAX] + b"\n")
            return json.loads(s.makefile("rb").readline(TAILLE_MAX * 4) or b"{}")
    except (OSError, ValueError):
        return {"succes": False, "message": "intermédiaire Docker injoignable"}


def servir():
    import docker as docker_lib
    client = docker_lib.from_env()
    liste = autorises()
    chemin = chemin_socket()
    os.makedirs(os.path.dirname(chemin), mode=0o700, exist_ok=True)
    if os.path.exists(chemin):
        os.unlink(chemin)                  # ancien socket de ce même programme
    ancien = os.umask(0o177)               # socket créé en 600
    serveur = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    serveur.bind(chemin)
    os.umask(ancien)
    groupe = os.environ.get("MCP_INTERMEDIAIRE_GROUPE")
    if groupe:                             # audit, constat 16
        import grp
        gid = grp.getgrnam(groupe).gr_gid
        os.chown(os.path.dirname(chemin), -1, gid)
        os.chmod(os.path.dirname(chemin), 0o750)
        os.chown(chemin, -1, gid)
        os.chmod(chemin, 0o660)
    serveur.listen(8)
    print(f"[intermédiaire] prêt sur {chemin} ; {len(liste)} conteneur(s) autorisé(s)", flush=True)
    while True:
        conn, _ = serveur.accept()
        with conn:
            conn.settimeout(5)
            try:
                ligne = conn.makefile("rb").readline(TAILLE_MAX + 1)
                demande = json.loads(ligne) if 0 < len(ligne) <= TAILLE_MAX else None
            except (OSError, ValueError):
                demande = None
            reponse = traiter(demande, liste, client)
            print(json.dumps({"heure": datetime.now(timezone.utc).isoformat(),
                              "demande": demande if isinstance(demande, dict) else "invalide",
                              "succes": reponse["succes"]}, ensure_ascii=False), flush=True)
            try:
                conn.sendall(json.dumps(reponse, ensure_ascii=False).encode() + b"\n")
            except OSError:
                pass


if __name__ == "__main__":
    servir()
