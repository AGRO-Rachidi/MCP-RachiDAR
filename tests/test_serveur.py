"""Serveur du tableau de bord : délais, plafond, TLS lent (pentest W10) ; Host (W14)."""
import os
import socket
import subprocess
import sys
import threading
import time

import pytest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "dashboard"))
import serveur


def appli(environ, start_response):
    start_response("200 OK", [("Content-Type", "text/plain"), ("Content-Length", "2")])
    return [environ["wsgi.url_scheme"][:2].encode()]


@pytest.fixture
def lancer():
    ouverts = []

    def _lancer(maxi=64, delai=1, tls=None):
        g = type("G", (serveur.Guichet,), {"delai_demande": delai, "log": lambda *a, **k: None})
        c = type("S", (serveur.Serveur,), {"connexions_max": maxi})
        s = c("127.0.0.1", 0, appli, tls, g)
        threading.Thread(target=s.serve_forever, daemon=True).start()
        ouverts.append(s)
        return s.server_address[1]
    yield _lancer
    for s in ouverts:
        s.shutdown()
        s.server_close()


def demander(port, tls=None):
    s = socket.create_connection(("127.0.0.1", port), timeout=5)
    if tls:
        s = tls.wrap_socket(s)
    s.sendall(b"GET / HTTP/1.0\r\nHost: localhost\r\n\r\n")
    r = b""
    while True:
        m = s.recv(4096)
        if not m:
            break
        r += m
    s.close()
    return r


def test_reponse_sans_version(lancer):
    r = demander(lancer())
    assert r.startswith(b"HTTP/1.1 200") or r.startswith(b"HTTP/1.0 200")
    assert b"Python" not in r and b"Werkzeug" not in r


def test_visiteur_muet_ou_goutte_a_goutte_raccroche(lancer):
    port = lancer(delai=1)
    s = socket.create_connection(("127.0.0.1", port), timeout=5)
    debut, ferme = time.time(), False
    # Un octet toutes les 0,2 s : aucune lecture n'est silencieuse, la durée TOTALE doit couper.
    while time.time() - debut < 4 and not ferme:
        try:
            s.sendall(b"G")
            s.settimeout(0.2)
            ferme = s.recv(10) == b""
        except socket.timeout:
            pass
        except OSError:
            ferme = True
    s.close()
    assert ferme and time.time() - debut < 3


def test_plafond_puis_places_rendues(lancer):
    port = lancer(maxi=3, delai=1)
    muets = [socket.create_connection(("127.0.0.1", port), timeout=5) for _ in range(3)]
    time.sleep(0.3)
    try:
        assert demander(port) == b""                       # complet : refus immédiat
    except ConnectionError:
        pass
    time.sleep(1.5)
    assert b"200 OK" in demander(port)                     # les muets ont été raccrochés
    for m in muets:
        m.close()


def test_tls_un_visiteur_lent_ne_bloque_pas_les_autres(lancer, tmp_path):
    import ssl
    c, k = str(tmp_path / "c.pem"), str(tmp_path / "k.pem")
    subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-subj", "/CN=localhost",
                    "-days", "1", "-keyout", k, "-out", c], check=True, capture_output=True)
    port = lancer(tls=serveur.contexte_tls(c, k))
    muet = socket.create_connection(("127.0.0.1", port), timeout=5)   # ne commence jamais le TLS
    client = ssl.create_default_context(cafile=c)
    client.check_hostname = False
    debut = time.time()
    assert demander(port, client).endswith(b"ht")
    assert time.time() - debut < 2
    muet.close()


@pytest.mark.parametrize("hote,code", [
    ("localhost", 200), ("localhost:5000", 200), ("127.0.0.1:5000", 200), ("localhost:80@x", 421),
    ("localhost:80@evil", 421), ("evil.example", 421), ("[::1]:5000", 421), ("localhost:", 421)])
def test_forme_de_l_hote(hote, code):
    from flask import Flask
    import securite
    app = Flask(__name__)
    securite.installer(app, ["localhost", "127.0.0.1"])
    app.add_url_rule("/x", "x", lambda: "ok")
    r = app.test_client().get("/x", headers={"Host": hote})
    assert (r.status_code == 421) is (code == 421)


@pytest.mark.parametrize("hote", ["localhost:evil", "localhost:123456", "local host", "a/b", "", "[::1"])
def test_forme_de_l_hote_que_le_client_de_test_refuse_d_envoyer(hote):
    import securite
    assert not securite._FORME_HOTE.fullmatch(hote)
