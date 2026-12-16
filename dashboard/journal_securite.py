"""
MCP-RachiDAR : journal de sécurité du tableau de bord (2026-12-15, pentest W7).

Pourquoi : avant, rien ne gardait la trace de QUI s'était connecté, de qui avait
échoué, ni de qui avait isolé un serveur. En cas d'abus (un collègue qui coupe un
service, un compte qui sert à autre chose que la sécurité), il n'y avait aucune preuve.

Comment : une ligne JSON par événement, dans logs/securite.jsonl (droits 0600). Chaque
ligne porte un « sceau » : un HMAC-SHA256 calculé sur la ligne ET sur le sceau de la ligne
précédente, avec une clé dérivée du secret du tableau de bord (.env). Analogie : un cahier
dont chaque page est cousue à la précédente. Qui modifie, supprime ou insère une ligne
sans connaître la clé casse la couture, et « ./mcp-rachidar journal verifier » le voit.

Limite (écrite au JOURNAL) : quelqu'un qui possède la clé (.env) ou qui efface TOUT le
fichier n'est pas détecté par ce seul mécanisme ; pour cela, copier le journal vers une
autre machine (SIEM) au fil de l'eau.
"""

import hashlib
import hmac
import json
import os
import threading
import time

_VERROU = threading.Lock()
SCEAU_INITIAL = "0" * 64


def cle_depuis_secret(secret):
    """Clé propre au journal : on ne réutilise jamais telle quelle la clé des sessions."""
    return hmac.new(str(secret or "").encode(), b"mcp-rachidar journal de securite v1", hashlib.sha256).digest()


def _sceller(cle, precedent, contenu):
    return hmac.new(cle, (precedent + "\n" + contenu).encode(), hashlib.sha256).hexdigest()


def _dernier_sceau(chemin):
    try:
        with open(chemin, "rb") as f:
            f.seek(0, os.SEEK_END)
            taille = f.tell()
            f.seek(max(0, taille - 8192))
            lignes = f.read().splitlines()
        return json.loads(lignes[-1])["sceau"] if lignes else SCEAU_INITIAL
    except (OSError, ValueError, KeyError, IndexError):
        return SCEAU_INITIAL


class JournalSecurite:
    def __init__(self, chemin, secret):
        self.chemin = chemin
        self.cle = cle_depuis_secret(secret)

    def ecrire(self, evenement, **details):
        """Ajoute un événement. Les détails sont tronqués : un nom de compte de 10 Mo ne
        doit pas remplir le disque (entrée venue d'un formulaire)."""
        propres = {k: (str(v)[:200] if v is not None else None) for k, v in details.items()}
        with _VERROU:
            os.makedirs(os.path.dirname(os.path.abspath(self.chemin)), exist_ok=True)
            precedent = _dernier_sceau(self.chemin)
            contenu = json.dumps({"date": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
                                  "evenement": str(evenement)[:60], **propres},
                                 ensure_ascii=False, sort_keys=True)
            ligne = json.loads(contenu)
            ligne["sceau"] = _sceller(self.cle, precedent, contenu)
            fd = os.open(self.chemin, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
            with os.fdopen(fd, "a", encoding="utf-8") as f:
                f.write(json.dumps(ligne, ensure_ascii=False, sort_keys=True) + "\n")


def verifier(chemin, secret):
    """(nombre de lignes valides, numéro de la première ligne cassée ou None)."""
    cle = cle_depuis_secret(secret)
    precedent = SCEAU_INITIAL
    n = 0
    try:
        with open(chemin, encoding="utf-8") as f:
            for numero, brute in enumerate(f, 1):
                try:
                    ligne = json.loads(brute)
                    sceau = ligne.pop("sceau")
                except (ValueError, KeyError, AttributeError):
                    return n, numero
                contenu = json.dumps(ligne, ensure_ascii=False, sort_keys=True)
                if not hmac.compare_digest(sceau, _sceller(cle, precedent, contenu)):
                    return n, numero
                precedent = sceau
                n += 1
    except FileNotFoundError:
        return 0, None
    return n, None
