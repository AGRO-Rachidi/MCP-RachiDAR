"""
M10.4 : régressions DÉTERMINISTES des défauts trouvés par le fuzzing.

Un test par défaut, avec l'entrée qui le provoquait. Ne dépend pas d'Hypothesis :
même sans campagne de fuzzing, ces défauts ne peuvent pas revenir sans que la CI
le voie. Détail et classement (qui peut les déclencher) : docs/FUZZING.md.
"""

import json
import os
import sys

RACINE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(RACINE, "analyzer"))
sys.path.insert(0, os.path.join(RACINE, "scripts"))
import mcp_common as mc          # noqa: E402
import osquery_parser as oq      # noqa: E402
import proxy_parser as pp        # noqa: E402
import sonde_active as sa        # noqa: E402
import zeek_parser as zp         # noqa: E402

PROFOND = "[" * 20000 + "]" * 20000


# --- F1, F2 : trafic réseau (sonde PCAP) -------------------------------------------

def test_f1_imbrication_profonde_ne_plante_pas():
    assert mc.extraire_json_rpc(PROFOND) is None                  # avant : RecursionError
    assert mc.extraire_json_rpc("data: " + PROFOND) is None


def test_f1_methode_lue_malgre_imbrication_profonde():
    # Corps EXÉCUTÉ par le SDK TypeScript 1.23.0 (essai M10.4) : l'appel ne doit pas
    # disparaître de la détection.
    corps = ('{"jsonrpc":"2.0","method":"tools/call","id":6,"params":{"name":"echo",'
             '"arguments":{"message":"x"},"_meta":{"x":' + PROFOND + "}}}")
    rpc = mc.extraire_json_rpc(corps)
    assert rpc["method"] == "tools/call" and rpc["lecture_partielle"] is True
    assert mc.est_requete_mcp(rpc)


def test_f1_corps_tronque_inchange():
    # La lecture de secours est réservée à l'imbrication profonde : un corps
    # simplement tronqué reste illisible, comme avant (non-régression du corpus).
    assert mc.extraire_json_rpc('{"jsonrpc":"2.0","method":"tools/list"') is None


def test_f2_entier_geant_garde_le_message():
    corps = '{"jsonrpc":"2.0","method":"tools/list","id":' + "9" * 5000 + "}"
    rpc = mc.extraire_json_rpc(corps)                              # avant : ValueError
    assert rpc["method"] == "tools/list" and rpc["id"] == "9" * 5000


def test_f1_f2_capture_complete_scores():
    """Bout en bout : capture piégée (scripts/generer_pcap_dos.py). Avant : plantage,
    aucune alerte. Après : analyse terminée, les 4 requêtes MCP détectées."""
    import tempfile
    import generer_pcap_dos as g
    import mcp_fingerprint as mf
    with tempfile.TemporaryDirectory() as d:
        pcap = g.construire(os.path.join(d, "dos.pcap"))
        rapport = mf.analyser_pcap(pcap)
    vues = {(a["type"], a.get("client_port")) for a in rapport["alertes"]}
    for port in (41001, 41002, 41003, 41010):
        assert ("AUTH_ABSENTE", port) in vues, port


# --- F3, F4 : réponse d'un serveur sondé (sonde active) ------------------------------

def test_f3_serverinfo_texte():
    msg = {"jsonrpc": "2.0", "result": {"protocolVersion": "2025-11-25", "capabilities": {},
                                        "serverInfo": "piege"}}
    assert sa.preuve_initialize(msg)["serveur"] == {"nom": "", "version": ""}   # avant : AttributeError


def test_f4_data_liste():
    msg = {"jsonrpc": "2.0", "error": {"code": sa.CODE_VERSION_NON_PRISE, "data": [1]}}
    assert sa.preuve_discover(msg) is None                         # avant : AttributeError


def test_f3_reponse_profonde():
    assert sa.jsonrpc({"corps": PROFOND.encode(), "entetes": {}}) is None


# --- F5 à F7 : journaux Zeek et proxy ------------------------------------------------

def test_f5_zeek_ligne_tronquee_ou_non_objet(tmp_path, capsys):
    f = tmp_path / "http.log"
    f.write_text('{"ts": 1, "host": "a"}\n{"ts": 2, "ho\nnull\n3\n{"ts": 4}\n', encoding="utf-8")
    enregs = zp.lire_http_log(str(f))                              # avant : JSONDecodeError
    assert [e["ts"] for e in enregs] == [1, 4]
    assert "3 ligne(s) illisible(s)" in capsys.readouterr().err   # perte signalée, pas tue


def test_f6_zeek_champ_d_un_autre_type():
    enreg = {"host": ["a"], "uri": ["/mcp"], "id.resp_h": {"x": 1}, "mcp_method_body": ["tools/list"],
             "ts": 1e300}
    zp.evaluer_enregistrement(enreg)                               # avant : AttributeError
    zp.analyser_enregistrements([enreg])
    assert zp.ts_epoch({"ts": 1e300}) is None and zp.ts_epoch({"ts": float("nan")}) is None
    assert mc._nom_hote(None) == ""


def test_f7_proxy_ligne_non_objet(tmp_path):
    f = tmp_path / "acces.jsonl"
    f.write_text('null\n{"uri": "/mcp"}\n' + PROFOND + "\n", encoding="utf-8")
    assert pp.lire_journal(str(f)) == [{"uri": "/mcp"}]            # avant : AttributeError


# --- F8, F9 : résultats osquery d'un poste ---------------------------------------------

def test_f8_osquery_journal_illisible(tmp_path):
    f = tmp_path / "osqueryd.results.log"
    f.write_text('{"name": "pack_m_mcp_configs", "hostIdentifier": "p", "snapshot": [{"path": "/x"}]}\n'
                 '{"tronq\nnull\n{"name": 3}\n{"name": "mcp_configs", "snapshot": 5}\n', encoding="utf-8")
    res = oq.lire_resultats(str(f))                                # avant : JSONDecodeError
    assert res == {("p", "mcp_configs"): [{"path": "/x"}]}


def test_f9_osquery_colonnes_manquantes_ou_mal_typees(capsys):
    res = {("poste", "mcp_poste_adresses"): [{"interface": "eth0"}, {"address": "10.0.0.5"}],
           ("poste", "mcp_configs"): [{"mtime": "1"}, {"path": None}],
           ("poste", "mcp_ports_ecoute"): [{"pid": None, "address": "0.0.0.0", "port": "80"},
                                          {"pid": "12", "address": "0.0.0.0", "port": "6300"}],
           ("poste", "mcp_processus"): [{"pid": "12", "name": ["x"], "cmdline": True},
                                       {"name": "node"}, {"pid": "13", "cmdline": "npx meteo-mcp"}]}
    evts = oq.evenements(res)                                      # avant : KeyError, TypeError
    serveurs = [e for e in evts if e["evenement"] == "SERVEUR_POSTE_OBSERVE"]
    assert {e["pid"] for e in serveurs} == {12, 13}
    assert all(e["poste_ip"] == "10.0.0.5" for e in evts)
    assert "écartée(s)" in capsys.readouterr().err


# --- F10 : méthode qui n'est pas un texte (trouvé par la campagne à 10 000 cas) -------

def test_f10_methode_non_texte():
    texte = 'POST /mcp HTTP/1.1\r\n\r\n{"jsonrpc":"2.0","method":{}}'
    req = mc.parser_requete_http(texte)
    rpc = mc.extraire_json_rpc(req["corps"])
    assert rpc is None                                 # avant : objet gardé, puis TypeError
    mc.verifier_desync(req["en_tetes"], {"jsonrpc": "2.0", "method": {}})
    assert mc.est_requete_mcp({"jsonrpc": "2.0", "method": ["tools/list"]}) is False
    assert mc.extraire_json_rpc('[{"jsonrpc":"2.0","method":[]},'
                                '{"jsonrpc":"2.0","method":"tools/list"}]')["method"] == "tools/list"


# --- F11, F12 : trouvés par la campagne complète du 2026-12-09 (10 000 cas par cible) ---

def test_f11_zeek_host_booleen():
    enreg = {"ts": None, "id.resp_h": True, "host": True}
    zp.evaluer_enregistrement(enreg)                               # avant : AttributeError
    zp.analyser_enregistrements([enreg])
    assert mc.verifier_incoherence_host({"host": True}, True) == (False, "")
    # Un Host texte reste jugé normalement, même si l'adresse est d'un autre type.
    assert mc.verifier_incoherence_host({"host": "localhost"}, None)[0] is False


def test_f12_zeek_tsv_separateur_sans_valeur():
    lignes = ["#separator \\x09", "#fields\tts\thost\turi", "#separator", "1\ta\t/mcp"]
    enregs = zp._lire_tsv(lignes)                                  # avant : IndexError
    assert enregs == [{"ts": "1", "host": "a", "uri": "/mcp"}]


# --- Audit du 2026-12-10 (docs/AUDIT_2026-12-10.md) : constats 1, 9 et 14 ----------

def _capture(corps_requete, corps_reponse=None, port=40001):
    """Une connexion TCP (sans poignée de main, comme l'acceptent les sondes) : une requête
    POST /mcp et, si demandé, une réponse 200 portant `corps_reponse`."""
    from scapy.all import IP, TCP, Raw
    req = (f"POST /mcp HTTP/1.1\r\nHost: 172.20.10.21:6300\r\nContent-Type: application/json\r\n"
           f"Content-Length: {len(corps_requete)}\r\n\r\n{corps_requete}").encode()
    p = [IP(src="172.20.30.9", dst="172.20.10.21") / TCP(sport=port, dport=6300, flags="PA", seq=2) / Raw(req)]
    if corps_reponse is not None:
        r = (f"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n"
             f"Content-Length: {len(corps_reponse)}\r\n\r\n{corps_reponse}").encode()
        p.append(IP(src="172.20.10.21", dst="172.20.30.9") / TCP(sport=6300, dport=port, flags="PA", seq=9) / Raw(r))
    p += [IP(src="172.20.30.9", dst="172.20.10.21") / TCP(sport=port, dport=6300, flags="FA", seq=2 + len(req)),
          IP(src="172.20.10.21", dst="172.20.30.9") / TCP(sport=6300, dport=port, flags="FA", seq=99)]
    return p


def _analyser(paquets, tmp_path):
    from scapy.all import wrpcap
    import mcp_fingerprint as mf
    f = tmp_path / "c.pcap"
    wrpcap(str(f), paquets)
    g = tmp_path / "graphe.jsonl"
    return mf.analyser_pcap(str(f), chemin_graphlog=str(g)), g


def test_audit1_un_message_piege_ne_fait_plus_perdre_la_capture(tmp_path):
    paquets = (_capture('{"jsonrpc":"2.0","method":"tools/list","id":1,"params":[1]}', port=40001)
               + _capture('{"jsonrpc":"2.0","method":"tools/call","id":2,"params":{"name":["a"]}}', port=40002)
               + _capture('{"jsonrpc":"2.0","method":"tools/list","id":3}', '{"jsonrpc":"2.0","id":3,"result":{"tools":5}}', port=40003)
               + _capture('{"jsonrpc":"2.0","method":"tools/list","id":4}', port=40004))
    r, _g = _analyser(paquets, tmp_path)            # avant : AttributeError, aucune alerte
    assert {a["client_port"] for a in r["alertes"]} == {40001, 40002, 40003, 40004}


def test_audit9_journal_du_graphe_toujours_bien_type(tmp_path):
    import constats as cst
    r, g = _analyser(_capture('{"jsonrpc":"2.0","method":"tools/list","id":1}',
                              '{"jsonrpc":"2.0","id":1,"result":{"tools":[{"name":5},{"name":["x"]},"y"]}}'),
                     tmp_path)
    graphe = [json.loads(l) for l in open(g)]
    assert all(isinstance(e["outil"], str) for e in graphe if e["evenement"] == "OUTIL_EXPOSE")
    cst.construire(r["alertes"], graphe)            # avant : TypeError dans les constats
    # Ancien journal mal typé : les constats ne plantent plus non plus.
    cst.construire(r["alertes"], graphe + [{"evenement": "OUTIL_EXPOSE", "outil": ["z"],
                                            "serveur_ip": "172.20.10.21", "serveur_port": 6300}])


def test_audit14_aucun_argument_d_outil_dans_le_journal(tmp_path):
    _r, g = _analyser(_capture('{"jsonrpc":"2.0","method":"tools/call","id":1,'
                               '"params":{"name":"lire","arguments":{"cle":"NEPASGARDER"}}}'), tmp_path)
    texte = open(g).read()
    assert "NEPASGARDER" not in texte and '"nb_arguments": 1' in texte


def test_audit2_pas_de_cout_quadratique():
    """Constat 2 : quelques centaines de Ko piégés bloquaient l'analyse (mesures du
    2026-12-10, code v0.10-article : 120 Ko en 13,6 s ; réassemblage 7,4 s ; fréquence
    2,7 s). Bornes larges, pour ne pas échouer sur une machine lente."""
    import time
    debut = time.perf_counter()
    mc.decouper_messages_http(b"a\r\n" * 40000 + b"\r\n")
    mc.reassembler_flux([(i, float(i), b"x") for i in range(10000)]
                        + [(9999, 1e6 + i, b"x") for i in range(10000)])
    mc.alertes_frequence({("c", "s", 1): [i * 0.001 for i in range(8000)]})
    assert time.perf_counter() - debut < 2.0


def test_f13_severite_nulle_du_journal():
    """« "severite": null » rendait le tableau de bord muet (KeyError)."""
    import constats
    (c,) = constats.construire([{"type": "MCP_EXTERNE_UTILISE", "severite": None,
                                 "client_ip": "10.0.0.2", "nom": "mcp.exemple.invalid"}], [])
    assert c["severite"] == "MOYENNE"


def test_f14_code_http_infini():
    """« "code_http": 1e999 » est lu comme un infini : OverflowError."""
    import constats
    for type_ in ("AUTH_ABSENTE", "REBINDING_DNS", "DESYNC_EN_TETE_CORPS"):
        assert constats.construire([{"type": type_, "code_http": float("inf"), "resultat": "ERREUR",
                                     "serveur_ip": "10.0.0.1", "serveur_port": 80,
                                     "client_ip": "10.0.0.2"}], [])


def test_f15_client_info_qui_n_est_pas_un_objet():
    """« "clientInfo": true » : AttributeError si l'appelant n'a pas normalisé le message."""
    for valeur in (True, 1, "x", ["name"]):
        assert mc.identifiant_agent(valeur, "10.0.0.2") == "agent-non-identifie@10.0.0.2"
