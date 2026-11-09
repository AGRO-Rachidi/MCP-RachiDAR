"""Tests de la fusion des vues (M9.5) : règles d'identité et de confiance."""

import fusion as fu


def alerte(ip, port, type_="AUTH_ABSENTE", origine="zeek-http.log", host=None):
    a = {"serveur_ip": ip, "serveur_port": port, "type": type_, "origine": origine,
         "timestamp": "2026-11-09T10:00:00+00:00"}
    if host:
        a["host"] = host
    return a


def recs(inv):
    inv.relier_par_nom()
    return {r["cle"]: r for r in inv.enregistrements()}


def test_meme_adresse_port_un_seul_serveur_corrobore():
    inv = fu.Inventaire()
    inv.passif([alerte("10.0.0.1", 6400)])
    inv.actif([{"ip": "10.0.0.1", "port": 6400, "classe": "MCP_CONFIRME"}])
    r = recs(inv)
    assert list(r) == ["10.0.0.1:6400"]
    assert r["10.0.0.1:6400"]["corrobore"] is True
    assert r["10.0.0.1:6400"]["confiance"] == "haute"
    assert set(r["10.0.0.1:6400"]["sources"]) == {"passif", "actif"}


def test_pcap_et_zeek_ne_se_corroborent_pas():
    # Même fil observé deux fois : une seule famille de sources.
    inv = fu.Inventaire()
    inv.passif([alerte("10.0.0.1", 6400, origine="pcap")])
    inv.passif([alerte("10.0.0.1", 6400, origine="zeek-http.log")])
    assert recs(inv)["10.0.0.1:6400"]["corrobore"] is False


def test_proxy_est_une_famille_distincte():
    inv = fu.Inventaire()
    inv.passif([alerte("10.0.0.1", 6400), alerte("10.0.0.1", 6400, origine="proxy-nginx")])
    r = recs(inv)["10.0.0.1:6400"]
    assert set(r["sources"]) == {"passif", "proxy"} and r["corrobore"] is True


def test_actif_non_mcp_ignore():
    inv = fu.Inventaire()
    inv.actif([{"ip": "10.0.0.2", "port": 80, "classe": "NON_MCP"},
               {"ip": "10.0.0.3", "port": 80, "classe": "INJOIGNABLE"}])
    assert recs(inv) == {}


def test_poste_stdio_et_http_du_meme_paquet_fusionnes():
    # Instabilité constatée en M9.3 : stdio:notes-mcp puis 8765 pour le même serveur.
    inv = fu.Inventaire()
    base = {"evenement": "SERVEUR_POSTE_OBSERVE", "poste": "p", "serveur_ip": "10.0.0.7",
            "paquet": "notes-mcp"}
    inv.poste([{**base, "serveur_port": "stdio:notes-mcp", "transport": "stdio-probable"},
               {**base, "serveur_port": 8765, "transport": "http", "expose_reseau": True}])
    r = recs(inv)
    assert list(r) == ["10.0.0.7:8765"]
    assert r["10.0.0.7:8765"]["exposition"] == ["locale", "reseau"]


def test_serveurs_publics_jamais_fusionnes_par_adresse():
    # Deux services publics derrière la même adresse d'hébergeur : deux serveurs.
    inv = fu.Inventaire()
    reg = {"type": "MCP_EXTERNE_UTILISE", "preuve": "sni", "nom_evocateur_mcp": True,
           "serveur_ip": "76.76.21.21", "serveur_port": 443}
    inv.registre([{**reg, "nom": "a-mcp.vercel.app"}, {**reg, "nom": "b-mcp.vercel.app"}])
    assert set(recs(inv)) == {"nom:a-mcp.vercel.app", "nom:b-mcp.vercel.app"}


def test_nom_rejoint_le_serveur_qui_le_porte_en_alias():
    inv = fu.Inventaire()
    inv.actif([{"ip": "10.0.0.4", "port": 6402, "classe": "MCP_PROTEGE",
                "metadonnees": {"resource": "https://mcp.interne.example:6402/mcp"}}])
    inv.registre([{"type": "MCP_EXTERNE_UTILISE", "preuve": "dns", "nom": "mcp.interne.example"}])
    r = recs(inv)
    assert list(r) == ["10.0.0.4:6402"]
    assert set(r["10.0.0.4:6402"]["sources"]) == {"actif", "registre"}


def test_authentification_contradictoire_signalee():
    inv = fu.Inventaire()
    inv.passif([alerte("10.0.0.1", 6400)])                                   # absente
    inv.actif([{"ip": "10.0.0.1", "port": 6400, "classe": "MCP_PROTEGE"}])  # exigée
    assert recs(inv)["10.0.0.1:6400"]["authentification"] == "contradictoire"
