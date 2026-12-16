"""Serveur web du tableau de bord, avec délais et plafond (pentest de la mission 11, W10).

Pourquoi ce fichier : le serveur fourni avec Flask attend SANS LIMITE un visiteur qui se
connecte et ne dit rien. Image : un guichet où chaque personne muette garde un employé ;
150 personnes muettes, et plus personne n'est servi. Ici :
  1. un visiteur a 15 secondes pour formuler sa demande, sinon on raccroche ;
  2. ensuite, un silence de plus de 30 secondes coupe aussi la connexion ;
  3. 64 demandes en même temps au plus : au-delà, la nouvelle est refusée tout de suite ;
  4. la poignée de main TLS se fait dans le fil du visiteur : avant, un seul visiteur lent
     bloquait tout le monde, car elle se faisait au guichet d'entrée ;
  5. la réponse n'annonce plus les versions de Python et de Werkzeug.

Pourquoi pas waitress (serveur de production en Python pur) : une dépendance de plus à
surveiller, et elle ne sait pas faire le TLS. Pour un usage ouvert à plusieurs personnes,
un vrai serveur frontal (nginx) reste conseillé devant l'outil.

Limite connue : un visiteur qui envoie le CORPS de sa demande octet par octet (un toutes
les 29 secondes) garde sa place. Le plafond protège la machine, pas la disponibilité."""

import socket
import ssl
import threading

from werkzeug.serving import ThreadedWSGIServer, WSGIRequestHandler

DELAI_DEMANDE = 15        # secondes pour recevoir la ligne de demande et les en-têtes
DELAI_SILENCE = 30        # secondes de silence tolérées pendant l'échange
CONNEXIONS_MAX = 64


class Guichet(WSGIRequestHandler):
    timeout = DELAI_SILENCE
    delai_demande = DELAI_DEMANDE
    _minuterie = None

    def version_string(self):
        return "MCP-RachiDAR"

    def _raccrocher(self):
        try:
            self.connection.shutdown(socket.SHUT_RDWR)
        except OSError:
            pass                           # déjà fermée par l'autre côté

    def _arreter_minuterie(self):
        if self._minuterie:
            self._minuterie.cancel()
            self._minuterie = None

    def handle_one_request(self):
        # Une limite par lecture ne suffit pas : un octet toutes les 14 secondes passerait.
        # La minuterie mesure donc la durée TOTALE jusqu'à la fin des en-têtes.
        self._minuterie = threading.Timer(self.delai_demande, self._raccrocher)
        self._minuterie.daemon = True
        self._minuterie.start()
        try:
            super().handle_one_request()
        finally:
            self._arreter_minuterie()

    def run_wsgi(self):
        self._arreter_minuterie()          # en-têtes complets : la demande est formulée
        super().run_wsgi()


class Serveur(ThreadedWSGIServer):
    daemon_threads = True
    connexions_max = CONNEXIONS_MAX

    def __init__(self, hote, port, app, tls=None, guichet=Guichet):
        super().__init__(hote, port, app, guichet)
        self._places = threading.BoundedSemaphore(self.connexions_max)
        # Renseigné APRÈS coup : Werkzeug s'en sert pour annoncer « https », mais
        # n'enveloppe pas la prise d'écoute (voir le point 4 ci-dessus).
        self.ssl_context = tls

    def process_request(self, request, client_address):
        if not self._places.acquire(blocking=False):
            self.shutdown_request(request)
            return
        try:
            super().process_request(request, client_address)
        except BaseException:
            self._places.release()
            raise

    def process_request_thread(self, request, client_address):
        try:
            if self.ssl_context is not None:
                request.settimeout(DELAI_DEMANDE)
                try:
                    request = self.ssl_context.wrap_socket(request, server_side=True)
                except (OSError, ssl.SSLError):
                    self.shutdown_request(request)
                    return
            super().process_request_thread(request, client_address)
        finally:
            self._places.release()


def contexte_tls(certificat, cle):
    c = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    c.minimum_version = ssl.TLSVersion.TLSv1_2
    c.load_cert_chain(certificat, cle)
    return c


def servir(app, hote, port, certificat=None, cle=None):
    tls = contexte_tls(certificat, cle) if certificat and cle else None
    serveur = Serveur(hote, port, app, tls)
    try:
        serveur.serve_forever()
    finally:
        serveur.server_close()
