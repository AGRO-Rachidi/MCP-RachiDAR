"""
M10.4 : fuzzing des parseurs (Hypothesis).

Pourquoi : tout ce que lisent ces fonctions vient d'un tiers potentiellement hostile
(paquets réseau, journaux Zeek ou proxy, résultats osquery d'un poste, réponses d'un
serveur sondé). CONTRAT : quelle que soit l'entrée, la fonction rend la main
normalement (elle peut ignorer, renvoyer None ou une liste vide), elle ne lève
JAMAIS d'exception. Un plantage = un déni de service : un seul paquet ou une seule
ligne piégée arrêterait l'analyse de tout le reste.

Deux profils (variable MCP_FUZZ_PROFIL) :
  ci        : peu de cas par cible, rapide, exécuté par la CI à chaque poussée ;
  campagne  : beaucoup de cas, pour la mesure publiée (scripts/campagne_fuzz.sh).
Chaque plantage trouvé est corrigé ET figé par un test déterministe dans
tests/test_fuzz_regressions.py (qui, lui, ne dépend pas du hasard).
"""

import json
import os
import struct
import sys

from hypothesis import HealthCheck, example, given, settings
from hypothesis import strategies as st

RACINE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(RACINE, "analyzer"))
import mcp_common as mc          # noqa: E402
import osquery_parser as oq      # noqa: E402
import proxy_parser as pp        # noqa: E402
import sonde_active as sa        # noqa: E402
import tls_metadata as tm        # noqa: E402
import zeek_parser as zp         # noqa: E402

_COMMUN = dict(deadline=None, suppress_health_check=[HealthCheck.too_slow,
                                                     HealthCheck.function_scoped_fixture])
settings.register_profile("ci", max_examples=150, database=None, **_COMMUN)
settings.register_profile("campagne", max_examples=int(os.getenv("MCP_FUZZ_CAS", "5000")), **_COMMUN)
settings.load_profile(os.getenv("MCP_FUZZ_PROFIL", "ci"))

# ---------------------------------------------------------------------------
# Générateurs d'entrées : du pur hasard ET du « presque valide », car un parseur
# rejette vite le pur hasard ; les défauts se cachent derrière un début correct.
# ---------------------------------------------------------------------------

_scalaires = st.none() | st.booleans() | st.integers() | st.floats(allow_nan=True) | st.text(max_size=40)
valeurs_json = st.recursive(_scalaires,
                            lambda f: st.lists(f, max_size=5) | st.dictionaries(st.text(max_size=12), f, max_size=5),
                            max_leaves=25)
CLES_MCP = ["jsonrpc", "method", "id", "params", "result", "error", "name", "arguments",
            "protocolVersion", "capabilities", "serverInfo", "clientInfo", "tools",
            "supportedVersions", "code", "data", "supported", "version"]


@st.composite
def json_mcp(draw):
    """Objet JSON qui RESSEMBLE à du JSON-RPC MCP, mais aux valeurs de type quelconque."""
    d = {"jsonrpc": draw(st.sampled_from(["2.0", "2.0", "1.0", None, 2]))}
    for cle in draw(st.lists(st.sampled_from(CLES_MCP), max_size=8, unique=True)):
        d[cle] = draw(valeurs_json if draw(st.booleans()) else st.dictionaries(
            st.sampled_from(CLES_MCP), valeurs_json, max_size=4))
    return d


# Textes hostiles connus : imbrication profonde (RecursionError), entier géant
# (ValueError au-delà de 4 300 chiffres), substituts UTF-16 isolés, nul, BOM.
HOSTILES = ["[" * 50000, '{"a":' * 50000, "1" * 5000, '{"jsonrpc":"2.0","id":' + "9" * 5000 + "}",
            '"\\ud800"', "\x00", "\ufeff{}", "data: " + "[" * 50000, "NaN", "-Infinity"]

texte_json = (valeurs_json.map(json.dumps) | json_mcp().map(json.dumps) | st.text(max_size=300)
              | st.sampled_from(HOSTILES))


@st.composite
def requete_http(draw):
    methode = draw(st.sampled_from(["POST", "GET", "OPTIONS", "HTTP/1.1", ""]) | st.text(max_size=8))
    chemin = draw(st.sampled_from(["/mcp", "/", "*"]) | st.text(max_size=20))
    version = draw(st.sampled_from(["HTTP/1.1", "HTTP/1.0", "HTTP/2", "XYZ"]))
    noms = ["Host", "Content-Length", "Transfer-Encoding", "Authorization", "Mcp-Method",
            "Mcp-Name", "MCP-Protocol-Version", "Mcp-Session-Id", "Content-Type", "Origin"]
    entetes = draw(st.lists(st.tuples(st.sampled_from(noms) | st.text(max_size=10),
                                      st.text(max_size=60) | st.sampled_from(["chunked", "-1", "99999999999", "=?utf-8?b?////?="])),
                            max_size=8))
    corps = draw(texte_json)
    sep = draw(st.sampled_from(["\r\n", "\n", "\r\n\r\n"]))
    return (f"{methode} {chemin} {version}\r\n" + "".join(f"{k}: {v}{sep}" for k, v in entetes)
            + "\r\n" + corps)


# ---------------------------------------------------------------------------
# Couche commune (PCAP et Zeek passent par là)
# ---------------------------------------------------------------------------

@given(texte_json)
@example("[" * 50000)
@example("1" * 5000)
def test_extraire_json_rpc(corps):
    mc.extraire_json_rpc(corps)


@given(requete_http() | st.text(max_size=400))
def test_parser_http_puis_regles(texte):
    req = mc.parser_requete_http(texte)
    mc.parser_reponse_http(texte)
    if req:
        rpc = mc.extraire_json_rpc(req["corps"])
        mc.evaluer_requete(req["en_tetes"], (rpc or {}).get("method"), "172.20.10.21")
        mc.detecter_version_protocole(req["en_tetes"], rpc)
        mc.verifier_desync(req["en_tetes"], rpc)
        if rpc is not None:
            mc.est_requete_mcp(rpc)
            mc.identifiant_agent((rpc.get("params") or {}).get("clientInfo")
                                 if isinstance(rpc.get("params"), dict) else None, "172.20.10.99")


@given(st.text(max_size=200))
def test_decoder_valeur_entete(valeur):
    mc.decoder_valeur_entete(valeur)


@given(st.lists(st.tuples(st.integers(0, 2**32 - 1), st.floats(0, 2e9, allow_nan=False),
                          st.binary(max_size=200)), max_size=12))
def test_reassembler_puis_decouper(segments):
    flux, _reperes = mc.reassembler_flux(segments)
    mc.decouper_messages_http(flux)


@given(st.binary(max_size=600) | requete_http().map(lambda t: t.encode("utf-8", "surrogatepass")))
@example(b"POST /mcp HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\nzz\r\n")
@example(b"POST /mcp HTTP/1.1\r\nContent-Length: -5\r\n\r\n")
@example(b"POST /mcp HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n-6\r\n")
@example(b"POST /mcp HTTP/1.1\r\nContent-Encoding: gzip\r\n\r\n\x1f\x8b\x08\x00")
def test_decouper_messages_http(octets):
    mc.decouper_messages_http(octets)


@given(st.binary(max_size=400))
@example(b"\x16\x03\x01\xff\xff\x01")
def test_extraire_sni(octets):
    mc.extraire_sni(octets)
    mc.extraire_sni(b"\x16\x03\x01" + octets)


# ---------------------------------------------------------------------------
# Lecteur PCAP maison (tls_metadata) et ClientHello
# ---------------------------------------------------------------------------

@given(st.binary(max_size=400))
def test_parser_client_hello(octets):
    tm.parser_client_hello(octets)
    tm.parser_client_hello(b"\x16\x03\x01" + struct.pack(">H", len(octets) + 4) + b"\x01" + octets)


ENTETE_PCAP = struct.pack("<IHHiIII", 0xa1b2c3d4, 2, 4, 0, 0, 65535, 1)


@given(st.binary(max_size=600))
@example(struct.pack("<IIII", 0, 0, 0xFFFFFFFF, 0xFFFFFFFF))
def test_lire_pcap_maison(tmp_path_factory, octets):
    for contenu in (octets, ENTETE_PCAP + octets):
        f = tmp_path_factory.mktemp("pcap") / "x.pcap"
        f.write_bytes(contenu)
        try:
            list(tm._lire_pcap(str(f)))
        except ValueError as e:
            # Seul refus admis : « ce n'est pas un PCAP », levé AVANT toute lecture.
            assert "PCAP" in str(e) or "pcap" in str(e), e


# ---------------------------------------------------------------------------
# Journaux : Zeek (JSON et TSV), proxy, osquery
# ---------------------------------------------------------------------------

lignes_journal = st.lists(json_mcp().map(json.dumps) | valeurs_json.map(json.dumps)
                          | st.text(max_size=120).filter(lambda s: "\n" not in s and "\r" not in s),
                          min_size=1, max_size=6)


@given(lignes_journal, st.booleans())
def test_zeek_lire_et_analyser(tmp_path_factory, lignes, json_d_abord):
    if json_d_abord:
        lignes = ['{"ts": 1}'] + lignes        # force la branche JSON
    f = tmp_path_factory.mktemp("zeek") / "http.log"
    f.write_text("\n".join(lignes) + "\n", encoding="utf-8", errors="surrogatepass")
    enregs = zp.lire_http_log(str(f))
    zp.analyser_enregistrements(enregs)


@given(st.dictionaries(st.sampled_from(["ts", "id.orig_h", "id.resp_h", "id.resp_p", "host", "uri",
                                        "method", "status_code", "mcp_method", "mcp_name",
                                        "mcp_protocol_version", "mcp_auth", "mcp_tool",
                                        "mcp_methode_dupliquee", "uid", "mcp_corps_methode"]),
                       valeurs_json, max_size=12))
def test_zeek_evaluer_enregistrement(enreg):
    zp.evaluer_enregistrement(enreg)
    zp.analyser_enregistrements([enreg, enreg])


@given(st.text(max_size=300))
def test_zeek_tsv(texte):
    zp._lire_tsv(("#separator \\x09\n#fields\tts\thost\turi\n" + texte).split("\n"))


@given(lignes_journal)
def test_proxy_lire_et_analyser(tmp_path_factory, lignes):
    f = tmp_path_factory.mktemp("proxy") / "acces.jsonl"
    f.write_text("\n".join(lignes) + "\n", encoding="utf-8", errors="surrogatepass")
    pp.analyser_journal_proxy(str(f))


@given(lignes_journal)
def test_osquery_journal(tmp_path_factory, lignes):
    f = tmp_path_factory.mktemp("osq") / "osqueryd.results.log"
    f.write_text("\n".join(lignes) + "\n", encoding="utf-8", errors="surrogatepass")
    oq.evenements(oq.lire_resultats(str(f)))


@given(st.dictionaries(st.sampled_from(["mcp_configs", "mcp_processus", "mcp_ports_ecoute",
                                        "mcp_poste_adresses"]),
                       st.lists(st.dictionaries(st.sampled_from(["path", "cmdline", "name", "pid", "port",
                                                                 "address", "contenu", "data", "uid",
                                                                 "interface", "protocol"]),
                                                valeurs_json, max_size=6), max_size=4), max_size=4))
def test_osquery_evenements(par_requete):
    oq.evenements({("poste-x", q): lignes for q, lignes in par_requete.items()})


@given(st.text(max_size=300))
def test_osquery_ligne_de_commande(cmdline):
    oq.expurger(cmdline)
    oq.paquet_serveur(cmdline)
    oq.raisons(cmdline)
    oq.client_et_portee(cmdline)


# ---------------------------------------------------------------------------
# Sonde active : réponses d'un serveur sondé (potentiellement hostile)
# ---------------------------------------------------------------------------

@given(st.binary(max_size=300) | texte_json.map(lambda t: t.encode("utf-8", "surrogatepass")),
       st.sampled_from(["application/json", "text/event-stream", ""]))
@example(b'{"jsonrpc":"2.0","result":{"protocolVersion":"x","capabilities":{},"serverInfo":"piege"}}',
         "application/json")
@example(b'{"jsonrpc":"2.0","error":{"code":-32022,"data":[1]}}', "application/json")
def test_sonde_reponse(corps, type_contenu):
    msg = sa.jsonrpc({"corps": corps, "entetes": {"content-type": type_contenu}})
    sa.preuve_discover(msg)
    sa.preuve_initialize(msg)


@given(json_mcp())
def test_sonde_preuves_sur_objet(msg):
    sa.preuve_discover(msg)
    sa.preuve_initialize(msg)


@given(st.text(max_size=200), st.text(max_size=200))
def test_sonde_defi_et_url(defi, url):
    sa.lire_defi(defi)
    sa.lire_defi("Bearer " + defi)
    sa.meme_cible(url, {"ip": "172.20.10.43", "port": 6402, "tls": True, "hote": "srv"})


# ---------------------------------------------------------------------------
# Audit du 2026-12-10 : la BOUCLE COMPLÈTE de la sonde PCAP n'était pas fuzzée (les
# cibles ci-dessus testent ses fonctions une à une). Une requête et une réponse MCP
# quelconques dans une vraie capture : l'analyse doit toujours se terminer.
# ---------------------------------------------------------------------------

@given(json_mcp().map(json.dumps), json_mcp().map(json.dumps))
def test_sonde_pcap_de_bout_en_bout(tmp_path_factory, corps_requete, corps_reponse):
    from scapy.all import IP, TCP, Raw, wrpcap
    import mcp_fingerprint as mf
    req = (f"POST /mcp HTTP/1.1\r\nHost: h\r\nContent-Length: {len(corps_requete.encode())}\r\n\r\n"
           ).encode() + corps_requete.encode()
    rep = (f"HTTP/1.1 200 OK\r\nContent-Length: {len(corps_reponse.encode())}\r\n\r\n"
           ).encode() + corps_reponse.encode()
    p = [IP(src="10.0.0.1", dst="10.0.0.2") / TCP(sport=40000, dport=8000, flags="PA", seq=1) / Raw(req),
         IP(src="10.0.0.2", dst="10.0.0.1") / TCP(sport=8000, dport=40000, flags="PA", seq=1) / Raw(rep),
         IP(src="10.0.0.1", dst="10.0.0.2") / TCP(sport=40000, dport=8000, flags="FA", seq=1 + len(req)),
         IP(src="10.0.0.2", dst="10.0.0.1") / TCP(sport=8000, dport=40000, flags="FA", seq=1 + len(rep))]
    d = tmp_path_factory.mktemp("bout")
    wrpcap(str(d / "c.pcap"), p)
    r = mf.analyser_pcap(str(d / "c.pcap"), chemin_graphlog=str(d / "g.jsonl"))
    # Le filet de sécurité ne doit jamais servir : une erreur de message = défaut à corriger.
    assert r["messages_ignores"] == 0, r["erreurs_messages"]


# ---------------------------------------------------------------------------
# 2026-12-11 : cibles qui MANQUAIENT. La première aurait trouvé la boucle infinie de la
# taille de bloc négative : des octets au hasard ne forment presque jamais un message
# « chunked », il faut assembler des morceaux plausibles.
# ---------------------------------------------------------------------------

_morceau_http = st.sampled_from([
    b"POST /mcp HTTP/1.1\r\n", b"HEAD / HTTP/1.1\n", b"HTTP/1.1 200 OK\r\n", b"HTTP/1.1 100 Continue\r\n",
    b"HTTP/1.1 204 No Content\r\n", b"HTTP/1.1 101 x\r\n", b"HTTP/1.1 304\r\n", b"HTTP/ x\r\n",
    b"Transfer-Encoding: chunked\r\n", b"Content-Encoding: gzip\r\n", b"Content-Encoding: deflate\n",
    b"\r\n", b"\n", b"\r", b"0\r\n\r\n", b"{}", b'{"jsonrpc":"2.0","method":"tools/list"}',
    b"\xff\xfe{\x00", b"\x1f\x8b\x08\x00"]) | st.integers(-20, 70000).map(
        lambda n: f"Content-Length: {n}\r\n".encode()) | st.integers(-300, 300).map(
        lambda n: f"{n:x}\r\n".encode()) | st.binary(max_size=12)


@given(st.lists(_morceau_http, max_size=25).map(b"".join),
       st.lists(st.sampled_from(["GET", "HEAD", "POST"]), max_size=4))
def test_http_assemble(flux, methodes):
    for m in mc.decouper_messages_http(flux, methodes):
        mc.normaliser_rpc(mc.extraire_json_rpc(m["corps"]))


_CHAMPS_EVT = ["timestamp", "type", "evenement", "severite", "resultat", "code_http", "serveur_ip",
               "serveur_port", "client_ip", "client_port", "methode", "outil", "host_declare",
               "connexion_confirmee", "nom", "version", "empreinte_outils", "detail", "refusee_par_proxy"]
_TYPES_EVT = ["AUTH_ABSENTE", "REBINDING_DNS", "INVENTAIRE_OUTILS_EXPOSE", "DESYNC_EN_TETE_CORPS",
              "OUTIL_NON_AUTORISE", "SERVEUR_NON_DECLARE", "VERSION_PROTOCOLE_OBSOLETE",
              "FREQUENCE_ANORMALE", "HOTES_MULTIPLES", "CONNECTIVITE_SORTANTE_NON_DECLAREE",
              "MCP_EXTERNE_UTILISE", "MCP_TLS_OBSERVE", "REBINDING_SNI"]
_EVT_GRAPHE = ["OUTIL_EXPOSE", "OUTIL_INVOQUE", "IDENTITE_SERVEUR", "SERVEUR_OBSERVE", "AGENT_CONNECTE"]


def _evenement(cle, noms):
    """Événement plausible (type connu) dont les autres champs sont quelconques."""
    return st.builds(lambda d, n: {**d, cle: n}, st.dictionaries(
        st.sampled_from(_CHAMPS_EVT), valeurs_json, max_size=12), st.sampled_from(noms))


@given(st.lists(_evenement("type", _TYPES_EVT), max_size=4),
       st.lists(_evenement("evenement", _EVT_GRAPHE), max_size=4))
def test_constats_sur_journaux_alteres(alertes, graphe):
    """Le tableau de bord relit ces journaux à chaque page : une ligne altérée ne doit pas
    le rendre muet."""
    import agregation as ag
    import constats as cst
    cst.construire(alertes, graphe)
    ag.agreger_constats(alertes, graphe)


# --- 2026-12-16 : fonctions ajoutées après les pentests ------------------------------------------

import decisions as dcs              # noqa: E402
import noms_suspects as ns           # noqa: E402
import verifier_politique as vp      # noqa: E402

_SCALAIRE = st.one_of(st.none(), st.booleans(), st.integers(), st.floats(), st.text(max_size=40))
_OBJET = st.recursive(_SCALAIRE, lambda x: st.one_of(st.lists(x, max_size=5), st.dictionaries(
    st.one_of(st.sampled_from(sorted(vp.CLES | vp.CLES_SERVEUR | vp.CLES_SONDE | vp.CLES_DELAIS | vp.CLES_FREQUENCE)),
              st.text(max_size=12), st.integers()), x, max_size=6)), max_leaves=25)


# Numéros de séquence PROCHES : c'est le recouvrement de segments qu'on veut éprouver.
@given(st.lists(st.tuples(st.integers(0, 2**32 - 1) | st.integers(2**32 - 40, 2**32 - 1) | st.integers(0, 80),
                          st.floats(0, 2e9, allow_nan=False), st.binary(max_size=60)), max_size=12))
def test_versions_flux(segments):
    for flux, _reperes in mc.versions_flux(segments):
        assert isinstance(flux, (bytes, bytearray))
        mc.decouper_messages_http(flux)


@given(st.binary(max_size=400), st.one_of(st.text(max_size=60), st.sampled_from(
    ["application/json; charset=utf-7", "application/json;charset=\"UTF-16\"", "text/json; charset=utf-7-imap",
     "application/json; charset=idna", "application/json; charset=zip", "application/json; charset=undefined"])))
def test_corps_selon_charset(corps, type_contenu):
    tete = f"POST /mcp HTTP/1.1\r\nHost: x\r\nContent-Type: {type_contenu}\r\n".encode("utf-8", "surrogatepass")
    tete = tete + f"Content-Length: {len(corps)}\r\n\r\n".encode()
    mc.decouper_messages_http(tete + corps)
    en_tetes = {"content-type": type_contenu}
    mc.charset_suspect(en_tetes)
    mc.extraire_tous_json_rpc(mc._texte_corps(corps, en_tetes))


@given(st.text(max_size=80), st.lists(st.text(max_size=80), max_size=6))
def test_noms_suspects(nom, connus):
    imite = ns.ressemble_a(nom, connus)
    assert imite is None or (imite in connus and imite != nom)
    ns.remarque(nom, imite)


@given(_OBJET)
def test_verifier_politique(donnees):
    for niveau, texte in vp.verifier(donnees):
        assert niveau in ("ERREUR", "ATTENTION", "CONSEIL") and isinstance(texte, str)


@given(st.lists(st.dictionaries(st.sampled_from(["id", "constat", "genre", "etat", "expire", "severite", "outils",
                                                 "identite", "derniere_preuve", "auteur"]),
                                st.one_of(st.sampled_from(["c1", "normal", "regle", "active", "proposee",
                                                           "2026-12-01T10:00:00Z"]), _OBJET), max_size=10), max_size=5),
       _OBJET)
def test_decisions_fichier_altere(liste, derniere):
    c = {"id": "c1", "severite": "HAUTE", "outils_appeles": ["a"], "identite": {"nom": "x"}, "derniere": derniere}
    dcs.appliquer([c], liste)
    assert isinstance(c["ecarte"], bool)
