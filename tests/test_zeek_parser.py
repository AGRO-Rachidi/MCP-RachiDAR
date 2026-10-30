#!/usr/bin/env python3
"""
Tests du parser Zeek sur de VRAIS journaux Zeek, et cohérence avec
l'analyseur PCAP sur la MÊME capture réelle (tests/fixtures/demo-mcp.pcap).

Journaux produits par Zeek 9.0.0 (scripts/generer_logs_zeek.sh) :
  - http_standard.log : Zeek sans paquet (ce qu'a un SOC par défaut) ;
  - http.log / http.tsv.log : Zeek + zeek-mcp-sentinel, JSON et TSV.

On vérifie :
  1. avec le paquet, chaque flux lève exactement les alertes attendues
     (étiquettes indépendantes de la sonde), en JSON comme en TSV ;
  2. sans le paquet, seules les règles décidables sans authentification ni
     corps sont levées, et l'authentification est déclarée indéterminée
     (jamais "absente" à tort) ;
  3. aucune valeur d'en-tête d'authentification n'apparaît dans les journaux.

Les fixtures *_synthetique sont forgées (cas limite : format minimal).
"""

import os
import sys

import zeek_parser as z

ICI = os.path.dirname(__file__)
sys.path.insert(0, os.path.join(os.path.dirname(ICI), "scripts"))
import comparer_attendu_obtenu as comp  # noqa: E402

ZEEK = os.path.join(ICI, "fixtures", "zeek")
HTTP_PKG = os.path.join(ZEEK, "http.log")
HTTP_TSV = os.path.join(ZEEK, "http.tsv.log")
HTTP_STD = os.path.join(ZEEK, "http_standard.log")
SYNTH_JSON = os.path.join(ZEEK, "http_synthetique.json.log")
SYNTH_TSV = os.path.join(ZEEK, "http_synthetique.tsv.log")
ETIQUETTES = os.path.join(ICI, "fixtures", "demo-mcp.labels.csv")


def _comparer(chemin, tmp_path):
    sortie = tmp_path / "alertes.jsonl"
    rapport = z.analyser_zeek_http(chemin, chemin_log=str(sortie))
    return rapport, comp.comparer(ETIQUETTES, str(sortie))


def test_zeek_reel_avec_paquet_conforme(tmp_path):
    rapport, (lignes, conformes, _, orphelines) = _comparer(HTTP_PKG, tmp_path)
    assert rapport["paquet_zeek_mcp_sentinel"] is True
    assert rapport["serveurs_mcp_vus"] == 2
    assert (conformes, len(lignes)) == (16, 16)
    assert not orphelines


def test_zeek_reel_tsv_equivaut_json(tmp_path):
    _, (lignes, conformes, _, _) = _comparer(HTTP_TSV, tmp_path)
    assert (conformes, len(lignes)) == (16, 16)


def test_zeek_standard_sans_paquet_couverture_partielle(tmp_path):
    rapport, (lignes, conformes, _, _) = _comparer(HTTP_STD, tmp_path)
    assert rapport["auth_indeterminee"] is True
    # Sans le paquet, seuls REBINDING_DNS (par requête) et HOTES_MULTIPLES
    # (niveau serveur, M4.6) sont décidables : jamais d'AUTH_ABSENTE ni
    # d'inventaire, qui exigent l'en-tête d'auth ou le corps.
    types = {a["type"] for a in rapport["alertes"]}
    assert types == {"REBINDING_DNS", "HOTES_MULTIPLES"}
    # Les 8 flux non conformes sont exactement ceux qui exigent l'auth.
    manques = {e["classe"] for e, att, obt, ok in lignes if not ok}
    assert manques == {"exposition_sans_auth"}
    assert conformes == 8


def test_aucune_valeur_d_authentification_journalisee():
    # Parcours récursif : les sous-dossiers (pinot, mcp-2026) sont inclus.
    for racine, _d, noms in os.walk(ZEEK):
        for nom in noms:
            with open(os.path.join(racine, nom), encoding="utf-8") as f:
                contenu = f.read().lower()
            assert "jeton-factice" not in contenu and "bearer" not in contenu, nom


def test_synthetique_json_et_tsv_coherents():
    rj = z.analyser_zeek_http(SYNTH_JSON)
    rt = z.analyser_zeek_http(SYNTH_TSV)
    # REBINDING_DNS (par requête) et HOTES_MULTIPLES (niveau serveur, M4.6,
    # deux identités d'hôte dans la fixture forgée).
    assert sorted(a["type"] for a in rj["alertes"]) == ["HOTES_MULTIPLES",
                                                        "REBINDING_DNS"]
    assert "REBINDING_DNS" in [a["type"] for a in rt["alertes"]]


def test_coherence_avec_pcap_meme_capture(tmp_path):
    """PCAP et Zeek enrichi lèvent les mêmes alertes par flux."""
    import pytest
    pytest.importorskip("scapy", reason="scapy requis pour l'analyseur PCAP")
    import mcp_fingerprint as m
    pcap = os.path.join(ICI, "fixtures", "demo-mcp.pcap")
    par_flux = lambda alertes: sorted(
        (str(a["client_port"]), a["type"]) for a in alertes
        if a.get("client_port") not in (None, ""))
    a_pcap = par_flux(m.analyser_pcap(pcap)["alertes"])
    a_zeek = par_flux(z.analyser_zeek_http(HTTP_PKG)["alertes"])
    assert a_pcap == a_zeek


# ---------------------------------------------------------------------------
# Nom d'outil lu dans le corps (option MCPSentinel::log_tool_name, M4.0)
# ---------------------------------------------------------------------------

def _conformite(capture, log, tmp_path, politique=None):
    sortie = tmp_path / f"{capture}.jsonl"
    z.analyser_zeek_http(log, chemin_log=str(sortie), politique=politique)
    lignes, ok, _, _ = comp.comparer(
        os.path.join(ICI, "fixtures", f"{capture}.labels.csv"), str(sortie),
        avec_politique=politique is not None)
    return ok, len(lignes), [e["scenario"] for e, a, o, k in lignes if not k]


def test_nom_outil_journalise_sans_arguments():
    log = os.path.join(ZEEK, "mcp-2026", "http.log")
    with open(log, encoding="utf-8") as f:
        contenu = f.read()
    assert "mcp_tool_name_body" in contenu
    # Les arguments des outils (identifiant de capteur, ligne) ne fuient pas.
    assert '"T1"' not in contenu and '"L2"' not in contenu


def test_zeek_2026_desync_sur_nom_detectee(tmp_path):
    # Avant M4.0 : 16/18 (M05, désynchronisation sur Mcp-Name, invisible).
    assert _conformite("mcp-2026", os.path.join(ZEEK, "mcp-2026", "http.log"),
                       tmp_path) == (18, 18, [])


def test_zeek_pinot_outil_lu_epoque_heritee(tmp_path):
    assert _conformite("pinot", os.path.join(ZEEK, "pinot", "http.log"),
                       tmp_path)[:2] == (6, 6)


def test_zeek_version_du_corps_lue(tmp_path):
    """Depuis M4.6, le paquet lit protocolVersion dans le corps d'un
    initialize (époque héritée). Zeek détecte donc VERSION_PROTOCOLE_OBSOLETE
    comme la sonde PCAP : plus d'écart avec politique sur la capture 2026."""
    from politique import Politique
    pol = Politique.charger(os.path.join(os.path.dirname(ICI), "policy", "mcp_autorises.yml"))
    ok, n, rates = _conformite("mcp-2026", os.path.join(ZEEK, "mcp-2026", "http.log"),
                               tmp_path, pol)
    assert (ok, n) == (18, 18), rates


def test_zeek_desync_version_en_tete_corps(tmp_path):
    """Point M5.1 (après gel) : le paquet lit désormais la version du _meta du
    corps (mcp_meta_version_body). Un en-tête MCP-Protocol-Version qui la
    contredit lève DESYNC_EN_TETE_CORPS côté Zeek aussi, comme la sonde PCAP
    (Server Validation, spec 2026-07-28)."""
    import json
    enreg = {
        "ts": "2026-10-29T00:00:00Z", "uid": "CV", "id.orig_h": "172.20.128.5",
        "id.orig_p": 55555, "id.resp_h": "172.20.10.41", "id.resp_p": 6400,
        "method": "POST", "host": "localhost:6400", "uri": "/mcp",
        "status_code": 200,
        "mcp_method_header": "tools/call", "mcp_method_body": "tools/call",
        "mcp_name_header": "echo", "mcp_tool_name_body": "echo",
        "mcp_protocol_version": "2025-03-26",      # en-tête
        "mcp_meta_version_body": "2026-07-28",     # corps (_meta)
    }
    httplog = tmp_path / "http.log"
    httplog.write_text(json.dumps(enreg) + "\n")
    sortie = tmp_path / "alertes.jsonl"
    z.analyser_zeek_http(str(httplog), chemin_log=str(sortie))
    types = [json.loads(l)["type"] for l in sortie.read_text().splitlines() if l.strip()]
    assert "DESYNC_EN_TETE_CORPS" in types


def test_zeek_pas_de_desync_version_si_coherente(tmp_path):
    import json
    enreg = {
        "ts": "2026-10-29T00:00:00Z", "uid": "CV2", "id.orig_h": "172.20.128.5",
        "id.orig_p": 55556, "id.resp_h": "172.20.10.41", "id.resp_p": 6400,
        "method": "POST", "host": "localhost:6400", "uri": "/mcp",
        "status_code": 200,
        "mcp_method_header": "tools/call", "mcp_method_body": "tools/call",
        "mcp_name_header": "echo", "mcp_tool_name_body": "echo",
        "mcp_protocol_version": "2026-07-28",
        "mcp_meta_version_body": "2026-07-28",
    }
    httplog = tmp_path / "http.log"
    httplog.write_text(json.dumps(enreg) + "\n")
    sortie = tmp_path / "alertes.jsonl"
    z.analyser_zeek_http(str(httplog), chemin_log=str(sortie))
    contenu = sortie.read_text() if sortie.exists() else ""
    types = [json.loads(l)["type"] for l in contenu.splitlines() if l.strip()]
    assert "DESYNC_EN_TETE_CORPS" not in types


def test_est_mcp_chemin_exact_pas_sous_chaine():
    """M5.3 : un chemin qui CONTIENT 'mcp' sans ÊTRE l'endpoint MCP ne doit pas
    être pris pour du MCP (faux positif observé sur trafic tiers réel :
    /mcp/prod/v-432/default/mcpDesktop.css sur nordstromrack.com)."""
    # Négatifs : 'mcp' n'est qu'un segment d'URL banal.
    assert not z._est_mcp({"uri": "/mcp/prod/v-432/default/mcpDesktop.css"})
    assert not z._est_mcp({"uri": "/mcp/prod/v-432/default/mcpDesktop.js"})
    assert not z._est_mcp({"uri": "/static/mcp.css"})
    # Positifs : le chemin EST l'endpoint MCP (avec ou sans query / slash final).
    assert z._est_mcp({"uri": "/mcp"})
    assert z._est_mcp({"uri": "/mcp?session=1"})
    assert z._est_mcp({"uri": "/mcp/"})
    assert z._est_mcp({"uri": "/messages?sessionId=abc"})
    assert z._est_mcp({"uri": "/sse"})


def test_est_mcp_par_methode_sur_uri_quelconque():
    """Un serveur MCP exposé sur une URI quelconque reste détecté par la méthode
    JSON-RPC lue dans le corps."""
    assert z._est_mcp({"uri": "/api/v1", z.CHAMP_METHODE_CORPS: "tools/list"})
    assert not z._est_mcp({"uri": "/api/v1"})
