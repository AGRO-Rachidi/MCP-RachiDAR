"""Tests de la sonde active (M9.1).

Un faux serveur HTTP local (127.0.0.1 seulement) joue chaque rôle : MCP
moderne, protégé, hérité, non MCP, hostile. On vérifie la classe ET surtout
les garde-fous : rien n'est envoyé quand la sonde est désactivée ou la cible
hors plage, le plafond tient, aucune méthode autre que server/discover ou
initialize n'est jamais envoyée, une URL de métadonnées étrangère n'est pas
suivie, une réponse énorme n'est pas lue en entier.
"""

import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

import sonde_active as sa


class Faux(BaseHTTPRequestHandler):
    """Comportement choisi par l'attribut de classe 'role'."""
    role = "moderne"
    recues = []

    def log_message(self, *a):
        pass

    def _envoyer(self, code, corps=b"", entetes=None, type_="application/json"):
        self.send_response(code)
        self.send_header("Content-Type", type_)
        for k, v in (entetes or {}).items():
            self.send_header(k, v)
        self.send_header("Content-Length", str(len(corps)))
        self.end_headers()
        self.wfile.write(corps)

    def _noter(self, corps):
        Faux.recues.append({"verbe": self.command, "chemin": self.path,
                            "host": self.headers.get("Host"),
                            "auth": self.headers.get("Authorization"),
                            "methode": (corps or {}).get("method")})

    def do_GET(self):
        self._noter(None)
        port = self.server.server_address[1]
        if self.role in ("protege", "protege_ssrf") and \
                self.path == "/.well-known/oauth-protected-resource/mcp":
            doc = {"resource": f"http://127.0.0.1:{port}/mcp",
                   "authorization_servers": ["https://auth.exemple.invalid"],
                   "scopes_supported": ["mcp:lire"]}
            return self._envoyer(200, json.dumps(doc).encode())
        self._envoyer(404, b"absent", type_="text/plain")

    def do_DELETE(self):
        self._noter(None)
        self._envoyer(204)

    def do_POST(self):
        n = int(self.headers.get("Content-Length") or 0)
        corps = json.loads(self.rfile.read(n) or b"{}")
        self._noter(corps)
        m, port = corps.get("method"), self.server.server_address[1]
        r = self.role
        if r == "moderne_sur_mcp":
            if self.path != "/mcp":
                return self._envoyer(404, b"<html>accueil</html>", type_="text/html")
            r = "moderne"
        if r == "moderne" and m == "server/discover":
            res = {"supportedVersions": ["2026-07-28"], "capabilities": {"tools": {}}}
            return self._envoyer(200, json.dumps({"jsonrpc": "2.0", "id": 1,
                                                  "result": res}).encode())
        if r == "sse" and m == "server/discover":
            res = {"supportedVersions": ["2026-07-28"], "capabilities": {}}
            txt = "event: message\ndata: " + json.dumps(
                {"jsonrpc": "2.0", "id": 1, "result": res}) + "\n\n"
            return self._envoyer(200, txt.encode(), type_="text/event-stream")
        if r == "nom_exige":
            if not self.headers.get("Host", "").startswith("mcp-interne"):
                return self._envoyer(421, b"Invalid Host header", type_="text/plain")
            res = {"supportedVersions": ["2026-07-28"], "capabilities": {}}
            return self._envoyer(200, json.dumps({"jsonrpc": "2.0", "id": 1,
                                                  "result": res}).encode())
        if r == "protege":
            defi = f'Bearer error="invalid_token", resource_metadata="http://127.0.0.1:{port}' \
                   f'/.well-known/oauth-protected-resource/mcp", scope="mcp:lire"'
            return self._envoyer(401, b'{"error":"invalid_token"}',
                                 {"WWW-Authenticate": defi})
        if r == "protege_ssrf":
            defi = 'Bearer resource_metadata="http://169.254.169.254/latest/meta-data"'
            return self._envoyer(401, b"", {"WWW-Authenticate": defi})
        if r == "401_nu":
            return self._envoyer(401, b"non", type_="text/plain")
        if r == "herite":
            if m == "initialize":
                res = {"protocolVersion": "2025-11-25", "capabilities": {"tools": {}},
                       "serverInfo": {"name": "vieux", "version": "0.1"}}
                return self._envoyer(200, json.dumps({"jsonrpc": "2.0", "id": 1,
                                                      "result": res}).encode(),
                                     {"Mcp-Session-Id": "abc123"})
            return self._envoyer(400, json.dumps({"jsonrpc": "2.0", "id": 1, "error": {
                "code": -32601, "message": "Method not found"}}).encode())
        if r == "enorme":
            return self._envoyer(200, b"x" * (sa.LIMITE_CORPS * 4), type_="text/plain")
        self._envoyer(404, b"<html>rien</html>", type_="text/html")


@pytest.fixture
def serveur():
    Faux.recues = []
    srv = ThreadingHTTPServer(("127.0.0.1", 0), Faux)
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    yield srv
    srv.shutdown()
    srv.server_close()


def garde(actif=True, plages=("127.0.0.0/8",), **autres):
    conf = {"actif": actif, "plages_autorisees": list(plages),
            "intervalle_min_secondes": 0, "delai_secondes": 2}
    conf.update(autres)
    return sa.Garde(conf)


def lancer(serveur, role, tmp_path, g=None, noms=(), **cible):
    Faux.role = role
    j = sa.Journal(str(tmp_path / "journal.jsonl"))
    c = {"ip": "127.0.0.1", "port": serveur.server_address[1], "tls": False}
    c.update(cible)
    return sa.sonder(g or garde(), j, c, noms), tmp_path / "journal.jsonl"


def lignes(chemin):
    return [json.loads(l) for l in open(chemin)] if chemin.exists() else []


# --- garde-fous -----------------------------------------------------------------

def test_desactivee_par_defaut():
    assert sa.Garde({}).actif is False
    assert sa.Garde({"actif": "oui"}).actif is False     # seul true active


def test_desactivee_rien_n_est_envoye(serveur, tmp_path):
    r, j = lancer(serveur, "moderne", tmp_path, g=garde(actif=False))
    assert r["classe"] == "INDETERMINE" and "désactivée" in r["motif"]
    assert Faux.recues == []
    assert all(l["envoyee"] is False for l in lignes(j))


def test_hors_plage_aucun_paquet(serveur, tmp_path):
    r, j = lancer(serveur, "moderne", tmp_path, g=garde(plages=["10.0.0.0/8"]))
    assert r["classe"] == "REFUSE_HORS_PLAGE"
    assert Faux.recues == []
    assert lignes(j)[0]["envoyee"] is False


def test_nom_refuse_comme_cible():
    # Un nom n'est jamais résolu : seules des adresses dans les plages passent.
    assert garde().autorise("localhost") is False


def test_plafond_par_cible(serveur, tmp_path):
    r, _ = lancer(serveur, "herite", tmp_path, g=garde(requetes_max_par_cible=1))
    assert len(Faux.recues) == 1
    assert r["classe"] in ("INDETERMINE", "NON_MCP")


def test_jamais_tools_call_ni_jeton(serveur, tmp_path):
    for role in ("moderne", "protege", "herite", "non_mcp", "nom_exige"):
        lancer(serveur, role, tmp_path, noms=["mcp-interne"])
    assert {r["methode"] for r in Faux.recues} <= {"server/discover", "initialize", None}
    assert all(r["auth"] is None for r in Faux.recues)


def test_chaque_requete_journalisee(serveur, tmp_path):
    _, j = lancer(serveur, "herite", tmp_path)
    assert len(lignes(j)) == len(Faux.recues)


def test_reponse_enorme_lecture_plafonnee(serveur, tmp_path):
    _, j = lancer(serveur, "enorme", tmp_path)
    assert max(l.get("octets_lus", 0) for l in lignes(j)) <= sa.LIMITE_CORPS


def test_metadonnees_etrangeres_non_suivies(serveur, tmp_path):
    r, _ = lancer(serveur, "protege_ssrf", tmp_path)
    assert all(x["chemin"] != "/latest/meta-data" for x in Faux.recues)
    assert any("non suivie" in n for n in r["notes"])


def test_meme_cible():
    c = {"ip": "172.20.10.43", "port": 6402, "tls": True, "hote": "mcp.lab"}
    assert sa.meme_cible("https://mcp.lab:6402/.well-known/x", c)
    assert sa.meme_cible("https://172.20.10.43:6402/x", c)
    assert not sa.meme_cible("https://autre.lab:6402/x", c)
    assert not sa.meme_cible("https://mcp.lab:443/x", c)
    assert not sa.meme_cible("http://mcp.lab:6402/x", c)       # schéma différent


# --- classes ----------------------------------------------------------------------

def test_moderne_confirme(serveur, tmp_path):
    r, _ = lancer(serveur, "moderne", tmp_path)
    assert r["classe"] == "MCP_CONFIRME" and r["epoque"] == "2026-07-28"
    assert r["preuve"]["versions"] == ["2026-07-28"]
    assert Faux.recues[0]["methode"] == "server/discover"


def test_reponse_sse_lue(serveur, tmp_path):
    r, _ = lancer(serveur, "sse", tmp_path)
    assert r["classe"] == "MCP_CONFIRME"


def test_421_repli_sur_nom_connu(serveur, tmp_path):
    r, _ = lancer(serveur, "nom_exige", tmp_path, noms=["mcp-interne"])
    assert r["classe"] == "MCP_CONFIRME" and r["hote_utilise"] == "mcp-interne"
    assert Faux.recues[0]["host"].startswith("127.0.0.1")


def test_421_sans_nom_indetermine(serveur, tmp_path):
    r, _ = lancer(serveur, "nom_exige", tmp_path)
    assert r["classe"] == "INDETERMINE" and "421" in r["motif"]


def test_protege_identifie_sans_contournement(serveur, tmp_path):
    r, _ = lancer(serveur, "protege", tmp_path)
    assert r["classe"] == "MCP_PROTEGE" and r["confiance"] == "moyenne"
    assert r["metadonnees"]["authorization_servers"] == ["https://auth.exemple.invalid"]
    assert r["defi"]["scope"] == "mcp:lire"


def test_401_sans_defi_indetermine(serveur, tmp_path):
    r, _ = lancer(serveur, "401_nu", tmp_path)
    assert r["classe"] == "INDETERMINE"


def test_herite_confirme_et_session_fermee(serveur, tmp_path):
    r, _ = lancer(serveur, "herite", tmp_path)
    assert r["classe"] == "MCP_CONFIRME" and r["epoque"] == "héritée"
    assert r["preuve"]["serveur"]["nom"] == "vieux"
    assert Faux.recues[-1]["verbe"] == "DELETE"


def test_non_mcp(serveur, tmp_path):
    r, _ = lancer(serveur, "non_mcp", tmp_path)
    assert r["classe"] == "NON_MCP"


def test_injoignable(tmp_path):
    # Port fermé sur 127.0.0.1 : refus de connexion immédiat.
    import socket
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    j = sa.Journal(str(tmp_path / "j.jsonl"))
    r = sa.sonder(garde(), j, {"ip": "127.0.0.1", "port": port, "tls": False})
    assert r["classe"] == "INJOIGNABLE"


# --- lecture et candidats ------------------------------------------------------------

def test_lire_defi():
    d = sa.lire_defi('Bearer error="invalid_token", resource_metadata="https://a/b", scope="x y"')
    assert d == {"error": "invalid_token", "resource_metadata": "https://a/b", "scope": "x y"}
    assert sa.lire_defi('Basic realm="x"') is None


def test_preuve_erreur_32022():
    msg = {"jsonrpc": "2.0", "id": 1, "error": {"code": -32022, "message": "x",
                                                "data": {"supported": ["2026-07-28"]}}}
    assert sa.preuve_discover(msg)["par"] == "erreur -32022"
    # Une autre erreur JSON-RPC n'est PAS une preuve MCP.
    assert sa.preuve_discover({"jsonrpc": "2.0", "error": {"code": -32601}}) is None


def test_candidats_depuis_zeek(tmp_path):
    conn = tmp_path / "conn.log"
    ssl_ = tmp_path / "ssl.log"
    e = [
        {"proto": "tcp", "id.resp_h": "172.20.10.41", "id.resp_p": 6400,
         "conn_state": "SF", "service": "http", "duration": 0.1},
        {"proto": "tcp", "id.resp_h": "172.20.10.43", "id.resp_p": 6402,
         "conn_state": "SF", "service": "ssl", "duration": 0.2},
        {"proto": "tcp", "id.resp_h": "172.20.10.9", "id.resp_p": 443,
         "conn_state": "SF", "service": "ssl", "duration": 0.2},     # HTTPS banal
        {"proto": "tcp", "id.resp_h": "172.20.10.2", "id.resp_p": 7687,
         "conn_state": "SF", "service": "", "duration": 1},          # port exclu
        {"proto": "tcp", "id.resp_h": "172.20.10.50", "id.resp_p": 9000,
         "conn_state": "S0", "service": "", "duration": 0},          # non établie
        {"proto": "tcp", "id.resp_h": "172.20.10.60", "id.resp_p": 7000,
         "conn_state": "SF", "service": "", "duration": 120},        # flux long
    ]
    conn.write_text("\n".join(json.dumps(x) for x in e) + "\n")
    ssl_.write_text(json.dumps({"id.resp_h": "172.20.10.43", "id.resp_p": 6402,
                                "server_name": "mcp-protege.lab"}) + "\n")
    c = {(x["ip"], x["port"]): x for x in sa.candidats_depuis_zeek(str(conn), str(ssl_))}
    assert set(c) == {("172.20.10.41", 6400), ("172.20.10.43", 6402), ("172.20.10.60", 7000)}
    assert c[("172.20.10.43", 6402)]["tls"] is True
    assert c[("172.20.10.43", 6402)]["hote"] == "mcp-protege.lab"
    # Critère « flux long » retiré par défaut (M9.4, décision du superviseur) :
    # ce flux reste candidat pour une autre raison (service non identifié).
    assert not any("flux long" in r for r in c[("172.20.10.60", 7000)]["raisons"])
    avec = {(x["ip"], x["port"]): x for x in
            sa.candidats_depuis_zeek(str(conn), str(ssl_), duree_longue=30)}
    assert any("flux long" in r for r in avec[("172.20.10.60", 7000)]["raisons"])


def test_balayage_plafonne():
    g = garde(plages=["10.0.0.0/24"], ports_balayage=[6400, 6401], adresses_max_balayage=3)
    cands = sa.candidats_balayage(g)
    assert len(cands) == 6 and len({c["ip"] for c in cands}) == 3


# --- sondes passives : NOTRE trafic de sondage est écarté et compté (M9.1) ------
# Décision du superviseur : l'adresse seule ne suffit pas (usurpable par
# empoisonnement ARP). Un échange n'est écarté que s'il correspond à une ligne
# du JOURNAL de la sonde : adresse ET port source, cible, instant d'envoi.

SONDE, PORT_SONDE, T_ENVOI = "172.20.30.252", 55742, 1794229651.0
CIBLE = "172.20.10.50:8080"


def _politique(tmp_path, sources, journal=True):
    from datetime import datetime, timezone
    from politique import Politique
    conf = {"actif": False, "adresses_source": sources}
    if journal:
        j = tmp_path / "journal_sonde.jsonl"
        j.write_text(json.dumps({
            "ts_envoi": datetime.fromtimestamp(T_ENVOI, timezone.utc).isoformat(),
            "cible": CIBLE, "envoyee": True, "source": f"{SONDE}:{PORT_SONDE}"}) + "\n")
        conf["journaux"] = [str(j)]
    return Politique({"sonde_active": conf})


def _http_log(tmp_path, client, port=PORT_SONDE, ts=T_ENVOI + 0.1):
    e = {"ts": ts, "id.orig_h": client, "id.orig_p": port,
         "id.resp_h": "172.20.10.50", "id.resp_p": 8080, "method": "POST",
         "host": "172.20.10.50:8080", "uri": "/mcp", "status_code": 501,
         "auth_present": False, "mcp_method_header": "server/discover",
         "mcp_protocol_version": "2026-07-28", "mcp_method_body": "server/discover"}
    f = tmp_path / "http.log"
    f.write_text(json.dumps(e) + "\n")
    return str(f)


def test_zeek_ecarte_la_requete_journalisee(tmp_path):
    import zeek_parser as z
    log = _http_log(tmp_path, SONDE)
    a = z.analyser_zeek_http(log, politique=_politique(tmp_path, []))
    assert a["alertes"]                         # score A : la sonde s'alerte elle-même
    b = z.analyser_zeek_http(log, politique=_politique(tmp_path, [SONDE]))
    assert b["alertes"] == [] and b["requetes_sonde_active_ecartees"] == 1


def test_usurpation_ip_sonde_reste_detectee(tmp_path):
    # Attaquant qui usurpe l'adresse de la sonde : autre port source, ou autre
    # instant. Il ne correspond à aucune ligne du journal : il reste détecté.
    import zeek_parser as z
    pol = _politique(tmp_path, [SONDE])
    for port, ts in ((40001, T_ENVOI + 0.1), (PORT_SONDE, T_ENVOI + 3600)):
        r = z.analyser_zeek_http(_http_log(tmp_path, SONDE, port, ts), politique=pol)
        assert r["alertes"] and r["requetes_sonde_active_ecartees"] == 0


def test_adresse_declaree_sans_journal_rien_n_est_ecarte(tmp_path):
    import zeek_parser as z
    r = z.analyser_zeek_http(_http_log(tmp_path, SONDE),
                             politique=_politique(tmp_path, [SONDE], journal=False))
    assert r["alertes"] and r["requetes_sonde_active_ecartees"] == 0


def test_zeek_garde_le_trafic_tiers(tmp_path):
    import zeek_parser as z
    log = _http_log(tmp_path, "172.20.30.99")    # autre client : rien d'écarté
    b = z.analyser_zeek_http(log, politique=_politique(tmp_path, [SONDE]))
    assert b["alertes"] and b["requetes_sonde_active_ecartees"] == 0


def test_proxy_ecarte_la_requete_journalisee_seulement(tmp_path):
    import proxy_parser as pp
    ligne = {"ts": T_ENVOI + 0.1, "client_ip": SONDE, "client_port": str(PORT_SONDE),
             "server_addr": "172.20.10.50", "server_port": "8080",
             "host": "x", "method": "POST", "uri": "/mcp", "status": "200",
             "upstream_addr": "172.20.10.41:6400", "auth_present": False,
             "mcp_method_header": "tools/list", "mcp_protocol_version": "2026-07-28"}
    f = tmp_path / "p.log"
    f.write_text(json.dumps(ligne) + "\n")
    pol = _politique(tmp_path, [SONDE])
    assert pp.analyser_journal_proxy(str(f), politique=pol) == []
    f.write_text(json.dumps({**ligne, "client_port": "40001"}) + "\n")   # usurpation
    assert pp.analyser_journal_proxy(str(f), politique=pol)


def test_resource_concorde_signale(serveur, tmp_path):
    # Le faux serveur annonce http://127.0.0.1:<port>/mcp : concorde avec
    # l'adresse sondée ; sondé sous un autre nom, l'écart doit être signalé.
    r, _ = lancer(serveur, "protege", tmp_path)
    assert r["metadonnees"]["resource_concorde"] is True


def test_chemin_sans_preuve_ne_fait_pas_conclure(serveur, tmp_path):
    # Défaut M9.6 : « / » renvoie une page (404 ici), le vrai serveur est sur
    # « /mcp ». La sonde doit essayer le chemin suivant au lieu de conclure.
    Faux.role = "moderne_sur_mcp"
    g = garde(chemins=["/", "/mcp"])
    j = sa.Journal(str(tmp_path / "j.jsonl"))
    r = sa.sonder(g, j, {"ip": "127.0.0.1", "port": serveur.server_address[1], "tls": False})
    assert r["classe"] == "MCP_CONFIRME" and r["chemin"] == "/mcp"


def test_non_mcp_seulement_apres_tous_les_chemins(serveur, tmp_path):
    r, _ = lancer(serveur, "non_mcp", tmp_path, g=garde(chemins=["/", "/mcp"]))
    assert r["classe"] == "NON_MCP" and r["chemins_essayes"] == ["/", "/mcp"]


def test_h4_echanges_ecartes_visibles_dans_le_graphe(tmp_path):
    # Un journal de sonde falsifié rendait du trafic invisible SANS que rien ne le dise.
    import zeek_parser as z
    g = tmp_path / "g.log"
    z.analyser_zeek_http(_http_log(tmp_path, SONDE), politique=_politique(tmp_path, [SONDE]),
                         chemin_graphlog=str(g))
    e = [json.loads(x) for x in g.read_text().splitlines()]
    e = [x for x in e if x["evenement"] == "ECHANGES_ECARTES"]
    assert len(e) == 1 and e[0]["nombre"] == 1 and SONDE in e[0]["adresses"]
