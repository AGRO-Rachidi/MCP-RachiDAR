#!/usr/bin/env python3
"""
Tests des briques "double époque" et "désynchronisation" de mcp_common.

Les cas sont tirés des exemples de la spécification MCP 2026-07-28
(docs/REFERENCES.md), pas de nos propres hypothèses : par exemple le format
sentinelle Base64 de Mcp-Name, ou la liste des méthodes qui exigent Mcp-Name.
"""

import mcp_common as c

META_2026 = {"io.modelcontextprotocol/protocolVersion": "2026-07-28"}


def test_version_moderne_lue_dans_le_meta():
    rpc = {"method": "tools/list", "params": {"_meta": META_2026}}
    v = c.detecter_version_protocole({"mcp-protocol-version": "2026-07-28"}, rpc)
    assert v == {"protocole_version": "2026-07-28", "epoque": "moderne"}


def test_le_corps_fait_foi_sur_l_en_tete():
    # Spécification : "The body remains the source of truth".
    rpc = {"method": "tools/list", "params": {"_meta": META_2026}}
    v = c.detecter_version_protocole({"mcp-protocol-version": "2025-06-18"}, rpc)
    assert v["protocole_version"] == "2026-07-28"


def test_version_heritee_par_initialize():
    rpc = {"method": "initialize", "params": {"protocolVersion": "2025-06-18"}}
    v = c.detecter_version_protocole({}, rpc)
    assert v == {"protocole_version": "2025-06-18", "epoque": "heritee"}


def test_version_heritee_par_en_tete_seul():
    v = c.detecter_version_protocole({"mcp-protocol-version": "2025-11-25"},
                                     {"method": "tools/list"})
    assert v["epoque"] == "heritee"


def test_epoque_inconnue_sans_indice():
    v = c.detecter_version_protocole({}, {"method": "tools/list"})
    assert v == {"protocole_version": "", "epoque": "inconnue"}


def test_desync_methode():
    d = c.verifier_desync({"mcp-method": "tools/list"},
                          {"method": "tools/call", "params": {"name": "x"}})
    assert [x["entete"] for x in d] == ["Mcp-Method"]


def test_desync_nom_outil():
    d = c.verifier_desync({"mcp-method": "tools/call", "mcp-name": "lire_capteur"},
                          {"method": "tools/call",
                           "params": {"name": "arreter_ligne"}})
    assert d == [{"entete": "Mcp-Name", "valeur_entete": "lire_capteur",
                  "valeur_corps": "arreter_ligne"}]


def test_coherent_pas_de_desync():
    d = c.verifier_desync({"mcp-method": "tools/call", "mcp-name": "echo"},
                          {"method": "tools/call", "params": {"name": "echo"}})
    assert d == []


def test_desync_version_en_tete_contre_corps():
    # Défaut mis au jour par le test à l'aveugle M5.1 (S09) : un en-tête
    # MCP-Protocol-Version qui contredit le _meta du corps est une
    # non-conformité (Server Validation, 2026-07-28), à lever comme DESYNC.
    d = c.verifier_desync(
        {"mcp-protocol-version": "2025-03-26"},
        {"method": "tools/call",
         "params": {"name": "echo", "_meta": META_2026}})
    assert d == [{"entete": "MCP-Protocol-Version",
                  "valeur_entete": "2025-03-26",
                  "valeur_corps": "2026-07-28"}]


def test_pas_de_desync_version_si_en_tete_seul():
    # Une absence (ici le _meta du corps) n'est pas une contradiction.
    d = c.verifier_desync({"mcp-protocol-version": "2025-03-26"},
                          {"method": "tools/call", "params": {"name": "echo"}})
    assert d == []


def test_pas_de_desync_version_si_egales():
    d = c.verifier_desync(
        {"mcp-protocol-version": "2026-07-28"},
        {"method": "tools/call",
         "params": {"name": "echo", "_meta": META_2026}})
    assert d == []


def test_mcp_name_base64_decode_avant_comparaison():
    # Exemple de la spécification : "Hello, 世界" encodé en sentinelle Base64.
    d = c.verifier_desync(
        {"mcp-method": "tools/call", "mcp-name": "=?base64?SGVsbG8sIOS4lueVjA==?="},
        {"method": "tools/call", "params": {"name": "Hello, 世界"}})
    assert d == []


def test_mcp_name_ressource_compare_l_uri():
    d = c.verifier_desync(
        {"mcp-method": "resources/read", "mcp-name": "file:///a"},
        {"method": "resources/read", "params": {"uri": "file:///b"}})
    assert d and d[0]["valeur_corps"] == "file:///b"


def test_mcp_name_ignore_hors_methodes_concernees():
    # Mcp-Name n'est défini que pour tools/call, prompts/get, resources/read.
    d = c.verifier_desync({"mcp-method": "tools/list", "mcp-name": "x"},
                          {"method": "tools/list"})
    assert d == []


def test_severite_selon_reponse():
    assert c.severite_desync(200) == "HAUTE"     # accepté : non-conformité
    assert c.severite_desync(400) == "MOYENNE"   # rejeté : serveur conforme
    assert c.severite_desync(None) == "HAUTE"    # réponse non vue : prudence


def test_version_obsolete_selon_politique():
    assert c.version_obsolete("2025-06-18", ["2026-07-28"])
    assert not c.version_obsolete("2026-07-28", ["2026-07-28", "2025-11-25"])
    assert not c.version_obsolete("", ["2026-07-28"])


def test_hote_declare_supprime_faux_positif_rebinding():
    # Cas L08 de la capture réelle : nom DNS interne légitime.
    e = {"host": "mcp.usine.local:8080"}
    assert c.verifier_incoherence_host(e, "10.0.0.5")[0] is True
    assert c.verifier_incoherence_host(e, "10.0.0.5", ["mcp.usine.local"])[0] is False


def test_est_requete_mcp_discrimine_lsp_et_a2a():
    """M6.3 : distinguer le MCP des protocoles JSON-RPC confusables.
    initialize est partagé avec LSP : n'est MCP que s'il porte protocolVersion."""
    # MCP initialize (avec protocolVersion) -> MCP
    assert c.est_requete_mcp({"method": "initialize",
                              "params": {"protocolVersion": "2025-06-18",
                                         "clientInfo": {"name": "x"}}})
    # LSP initialize (processId/rootUri, pas de protocolVersion) -> PAS MCP
    assert not c.est_requete_mcp({"method": "initialize",
                                  "params": {"processId": 42,
                                             "rootUri": "file:///p",
                                             "capabilities": {"textDocument": {}}}})
    # A2A : méthodes propres, hors MCP_METHODS -> PAS MCP
    assert not c.est_requete_mcp({"method": "message/send", "params": {}})
    assert not c.est_requete_mcp({"method": "tasks/get", "params": {"id": "t"}})
    # Méthode MCP non ambiguë -> MCP
    assert c.est_requete_mcp({"method": "tools/list", "params": {}})
    # initialize sans params exploitables -> prudence, PAS MCP
    assert not c.est_requete_mcp({"method": "initialize"})
