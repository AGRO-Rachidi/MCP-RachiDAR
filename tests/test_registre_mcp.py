"""Tests de la correspondance avec le registre MCP officiel (M9.2).

Instantané FABRIQUÉ (noms en .example, RFC 2606) : on teste la logique, pas
le contenu du vrai registre.
"""

import json

import registre_mcp as rm

INSTANTANE = {
    "source": "test", "telecharge_le": "2026-11-09T00:00:00+00:00",
    "serveurs": [
        {"name": "io.example/meteo", "status": "active",
         "remotes": [{"type": "streamable-http", "url": "https://mcp.meteo.example/mcp"}]},
        {"name": "io.example/api", "status": "active",
         "remotes": [{"type": "streamable-http", "url": "https://api.generique.example/mcp"}]},
        {"name": "io.example/autre-sur-api", "status": "active",
         "remotes": [{"type": "sse", "url": "https://api.generique.example/sse"}]},
        {"name": "io.example/locataire", "status": "active",
         "remotes": [{"type": "streamable-http", "url": "https://{tenant}.saas.example/mcp"}]},
        {"name": "io.example/deprecie", "status": "deprecated",
         "remotes": [{"type": "streamable-http", "url": "https://mcp.ancien.example/mcp"}]},
        {"name": "io.example/retire", "status": "deleted",
         "remotes": [{"type": "streamable-http", "url": "https://mcp.retire.example/mcp"}]},
        {"name": "io.example/local-seulement", "status": "active", "remotes": []},
    ],
}


def registre():
    return rm.Registre(INSTANTANE)


def obs(nom, preuve="sni", client="172.20.30.240"):
    return {"ts": 1.0, "client": client, "serveur_ip": "172.20.10.60",
            "serveur_port": 443, "nom": nom, "preuve": preuve}


def test_index_et_statistiques():
    st = registre().statistiques()
    assert st == {"hotes_indexes": 3, "hotes_evocateurs_mcp": 2, "hotes_generiques": 1,
                  "hotes_modeles_ecartes": 1, "hotes_partages": 1}


def test_sni_nom_evocateur_moyenne():
    a = rm.detecter([obs("mcp.meteo.example")], registre())
    assert len(a) == 1 and a[0]["type"] == "MCP_EXTERNE_UTILISE"
    assert a[0]["severite"] == "MOYENNE" and a[0]["nom_evocateur_mcp"] is True
    assert a[0]["entrees_registre"] == ["io.example/meteo"]


def test_nom_insensible_casse_et_point_final():
    assert rm.detecter([obs("MCP.Meteo.Example.")], registre())


def test_domaine_mixte_nom_seul_inventaire_info():
    # Décision du superviseur : registre ouvert = donnée non fiable ; un domaine
    # mixte (nom générique) vu par son seul nom n'est qu'une entrée d'inventaire.
    a = rm.detecter([obs("api.generique.example")], registre())[0]
    assert a["type"] == "MCP_EXTERNE_INVENTAIRE" and a["severite"] == "INFO"
    assert a["domaine_mixte"] is True and a["nb_entrees_registre"] == 2
    d = rm.detecter([obs("api.generique.example", preuve="dns")], registre())[0]
    assert d["type"] == "MCP_EXTERNE_INVENTAIRE"


def obs_proxy(uri, nom="api.generique.example"):
    return {"ts": 2.0, "client": "172.20.30.240", "serveur_ip": None,
            "serveur_port": None, "nom": nom, "uri": uri, "preuve": "chemin"}


def test_domaine_mixte_preuve_de_chemin_alerte():
    a = rm.detecter([obs("api.generique.example"), obs_proxy("/mcp")], registre())
    assert len(a) == 1 and a[0]["type"] == "MCP_EXTERNE_UTILISE"
    assert a[0]["preuve"] == "chemin" and a[0]["severite"] == "MOYENNE"
    assert rm.detecter([obs_proxy("/sse?session=1")], registre())        # autre chemin déclaré


def test_domaine_mixte_visite_du_site_rien():
    # Une page web du même domaine n'est pas un usage MCP.
    assert rm.detecter([obs_proxy("/"), obs_proxy("/blog/article")], registre()) == []
    assert rm.detecter([obs_proxy("/mcpx")], registre()) == []        # préfixe trompeur


def test_chemin_racine_ne_prouve_rien():
    inst = {"serveurs": [{"name": "io.example/racine", "status": "active",
                          "remotes": [{"type": "sse", "url": "https://site.example/"}]}]}
    assert rm.detecter([obs_proxy("/", "site.example")], rm.Registre(inst)) == []


def test_observations_proxy(tmp_path):
    f = tmp_path / "proxy.log"
    f.write_text(json.dumps({"ts": 3, "client_ip": "10.0.0.8",
                             "host": "api.generique.example:443", "uri": "/mcp"}) + "\n")
    o = rm.observations_proxy(str(f))
    assert o[0]["nom"] == "api.generique.example" and o[0]["preuve"] == "chemin"


def test_dns_seul_basse():
    a = rm.detecter([obs("mcp.meteo.example", preuve="dns")], registre())[0]
    assert a["preuve"] == "dns" and a["severite"] == "BASSE"


def test_dns_puis_sni_une_seule_alerte_preuve_forte():
    a = rm.detecter([obs("mcp.meteo.example", "dns"), obs("mcp.meteo.example", "sni")],
                    registre())
    assert len(a) == 1 and a[0]["preuve"] == "sni"


def test_hote_modele_jamais_signale():
    assert rm.detecter([obs("client1.saas.example"), obs("saas.example")], registre()) == []


def test_serveur_retire_ignore_deprecie_garde():
    assert rm.detecter([obs("mcp.retire.example")], registre()) == []
    assert rm.detecter([obs("mcp.ancien.example")], registre())   # peut encore servir


def test_nom_inconnu_et_sous_domaine_non_signales():
    # Correspondance EXACTE seulement : un sous-domaine n'est pas le même hôte.
    assert rm.detecter([obs("intranet.exemple.test"), obs("x.mcp.meteo.example")],
                       registre()) == []


def test_liste_blanche_par_hote_ou_par_nom():
    assert rm.detecter([obs("mcp.meteo.example")], registre(),
                       autorises=["MCP.meteo.example"]) == []
    assert rm.detecter([obs("mcp.meteo.example")], registre(),
                       autorises=["io.example/meteo"]) == []


def test_observations_zeek(tmp_path):
    ssl_ = tmp_path / "ssl.log"
    dns = tmp_path / "dns.log"
    ssl_.write_text(json.dumps({"ts": 1, "id.orig_h": "10.0.0.5", "id.resp_h": "10.0.0.9",
                                "id.resp_p": 443, "server_name": "mcp.meteo.example"}) + "\n")
    dns.write_text(json.dumps({"ts": 2, "id.orig_h": "10.0.0.6",
                               "query": "api.generique.example"}) + "\n"
                   + json.dumps({"ts": 3, "id.orig_h": "10.0.0.6", "query": "-"}) + "\n")
    o = rm.observations_zeek(str(ssl_), str(dns))
    assert [(x["client"], x["preuve"]) for x in o] == [("10.0.0.5", "sni"), ("10.0.0.6", "dns")]
    a = rm.detecter(o, registre())
    assert {(x["client_ip"], x["preuve"]) for x in a} == {("10.0.0.5", "sni"), ("10.0.0.6", "dns")}


def test_observations_pcap():
    ev = [{"timestamp": "t", "client_ip": "10.0.0.5", "serveur_ip": "10.0.0.9",
           "serveur_port": 443, "sni": "mcp.meteo.example"},
          {"timestamp": "t", "client_ip": "10.0.0.5", "serveur_ip": "10.0.0.9",
           "serveur_port": 443, "sni": None}]
    assert len(rm.observations_tls_pcap(ev)) == 1


def test_horodatage_iso():
    a = rm.detecter([obs("mcp.meteo.example")], registre())[0]
    assert a["timestamp"] == "1970-01-01T00:00:01+00:00"
