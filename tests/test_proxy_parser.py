"""
Tests de la sonde « journal de proxy inverse » (analyzer/proxy_parser.py, M8.2).

Journal synthétique au format de proxy/nginx/nginx.conf : une ligne par cas,
chacune visant un comportement précis. Pas de Docker ni de réseau.
"""
import json
import os

import proxy_parser as pp
from politique import Politique

RACINE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
AMONT = "172.20.10.41:6400"          # serveur déclaré (port 6400) dans la politique
HOTE = "sentinel-target-mcp-2026"    # nom déclaré pour ce serveur


def ligne(port_client, **champs):
    base = {"ts": 1793700000.0 + port_client, "client_ip": "172.20.30.251",
            "client_port": str(port_client), "host": HOTE, "method": "POST",
            "uri": "/mcp", "status": "200", "upstream_addr": AMONT,
            "upstream_status": "200", "auth_present": False,
            "mcp_method_header": "", "mcp_name_header": "",
            "mcp_protocol_version": ""}
    base.update(champs)
    return base


CAS = [
    # 1. moderne, tools/list sans authentification
    ligne(1, mcp_method_header="tools/list", mcp_protocol_version="2026-07-28"),
    # 2. moderne, tools/list AUTHENTIFIÉ : sain
    ligne(2, mcp_method_header="tools/list", mcp_protocol_version="2026-07-28",
          auth_present=True),
    # 3. moderne, tools/call d'un outil absent de la politique, sans auth
    ligne(3, mcp_method_header="tools/call", mcp_name_header="outil_interdit",
          mcp_protocol_version="2026-07-28"),
    # 4. moderne, tools/call d'un outil autorisé, authentifié : sain
    ligne(4, mcp_method_header="tools/call", mcp_name_header="echo",
          mcp_protocol_version="2026-07-28", auth_present=True),
    # 5. héritée : pas de Mcp-Method (méthode dans le corps, invisible), version
    #    obsolète en en-tête, sans auth
    ligne(5, mcp_protocol_version="2025-06-18"),
    # 6. Host usurpé (rebinding)
    ligne(6, host="evil.attacker.example", mcp_method_header="tools/list",
          mcp_protocol_version="2026-07-28", auth_present=True),
    # 7. chemin non MCP, sans en-tête MCP : ignoré
    ligne(7, uri="/index.html"),
]


def analyser(tmp_path):
    journal = tmp_path / "mcp_access.log"
    journal.write_text("\n".join(json.dumps(c) for c in CAS) + "\n")
    pol = Politique.charger(os.path.join(RACINE, "policy", "mcp_autorises.yml"))
    return pp.analyser_journal_proxy(str(journal), politique=pol)


def types_par_port(alertes):
    out = {}
    for a in alertes:
        if a.get("client_port"):
            out.setdefault(int(a["client_port"]), set()).add(a["type"])
    return out


def test_moderne_sans_auth(tmp_path):
    t = types_par_port(analyser(tmp_path))
    assert t[1] == {"AUTH_ABSENTE", "INVENTAIRE_OUTILS_EXPOSE"}


def test_moderne_authentifie_sain(tmp_path):
    assert 2 not in types_par_port(analyser(tmp_path))


def test_outil_non_autorise_via_mcp_name(tmp_path):
    t = types_par_port(analyser(tmp_path))
    assert t[3] == {"AUTH_ABSENTE", "OUTIL_NON_AUTORISE"}


def test_outil_autorise_sain(tmp_path):
    assert 4 not in types_par_port(analyser(tmp_path))


def test_heritee_sans_methode_pas_d_auth_absente(tmp_path):
    # Sans méthode visible, on ne juge pas l'authentification ; la version
    # obsolète, portée par un en-tête, reste visible.
    t = types_par_port(analyser(tmp_path))
    assert t[5] == {"VERSION_PROTOCOLE_OBSOLETE"}


def test_rebinding(tmp_path):
    assert "REBINDING_DNS" in types_par_port(analyser(tmp_path))[6]


def test_chemin_non_mcp_ignore(tmp_path):
    assert 7 not in types_par_port(analyser(tmp_path))


def test_jamais_de_desynchronisation(tmp_path):
    # Le corps est invisible au proxy : DESYNC_EN_TETE_CORPS est indétectable.
    assert all(a["type"] != "DESYNC_EN_TETE_CORPS" for a in analyser(tmp_path))


def test_aucune_valeur_d_authentification(tmp_path):
    # Le journal ne contient que la présence ; rien ne doit ressortir d'autre.
    texte = json.dumps(analyser(tmp_path))
    assert "Bearer" not in texte


def test_serveur_identifie_en_amont(tmp_path):
    a = analyser(tmp_path)[0]
    assert (a["serveur_ip"], a["serveur_port"]) == ("172.20.10.41", 6400)


# --- M9.0 : requêtes refusées par le proxy lui-même (Host inconnu -> 421) ---
# Le proxy durci ne transmet pas ces requêtes : pas de upstream_addr. Avant M9.0,
# le parseur les ignorait, et une tentative de rebinding BLOQUÉE devenait
# invisible (mesuré : score A de docs/EVALUATION.md, partie 6).

def refusee(port_client, **champs):
    c = ligne(port_client, host="evil.attacker.example", status="421",
              upstream_addr="", upstream_status="", server_addr="172.20.30.20",
              server_port="443", mcp_method_header="tools/list",
              mcp_protocol_version="2026-07-28", auth_present=False)
    c.update(champs)
    return c


def analyser_lignes(tmp_path, lignes):
    journal = tmp_path / "mcp_access.log"
    journal.write_text("\n".join(json.dumps(c) for c in lignes) + "\n")
    pol = Politique.charger(os.path.join(RACINE, "policy", "mcp_autorises.yml"))
    return pp.analyser_journal_proxy(str(journal), politique=pol)


def test_refus_proxy_garde_seulement_le_rebinding(tmp_path):
    # Sans auth et avec une méthode MCP : AUTH_ABSENTE et INVENTAIRE jugeraient
    # un serveur MCP qui n'a jamais reçu la requête. Seul REBINDING_DNS reste.
    alertes = analyser_lignes(tmp_path, [refusee(20)])
    assert [a["type"] for a in alertes] == ["REBINDING_DNS"]
    a = alertes[0]
    assert a["refusee_par_proxy"] is True
    assert (a["serveur_ip"], a["serveur_port"]) == ("172.20.30.20", 443)
    assert a["code_http"] == 421


def test_refus_proxy_sans_adresse_ignore(tmp_path):
    # Ancien format de journal (sans server_addr) : comportement inchangé.
    c = refusee(21)
    del c["server_addr"], c["server_port"]
    assert analyser_lignes(tmp_path, [c]) == []


def test_refus_proxy_hors_agregats_serveur(tmp_path):
    # Une requête jamais servie ne doit pas créer de SERVEUR_NON_DECLARE ni de
    # HOTES_MULTIPLES pour l'écouteur du proxy.
    alertes = analyser_lignes(tmp_path, [refusee(22), refusee(23, host="autre.example")])
    assert {a["type"] for a in alertes} == {"REBINDING_DNS"}


# --- M9.0d : format du journal d'Envoy (proxy/envoy/envoy.yaml) ---------------
# Envoy type les valeurs autrement que nginx : ports et codes en NOMBRES, champs
# absents à null, et auth_present en CHAÎNE "true"/"false" (sortie de %CEL%).

def envoy(port_client, **champs):
    base = {"ts": str(1793700000.0 + port_client), "client_ip": "172.20.30.251",
            "client_port": port_client, "server_addr": "172.20.30.20",
            "server_port": 443, "sni": "mcp-2026.lab", "host": HOTE,
            "method": "POST", "uri": "/mcp", "status": 200,
            "upstream_addr": AMONT, "auth_present": "false",
            "mcp_method_header": "tools/list", "mcp_name_header": None,
            "mcp_protocol_version": "2026-07-28"}
    base.update(champs)
    return base


def test_envoy_auth_chaine_true_reconnue(tmp_path):
    # Faux positif du score A : "true" (chaîne) n'était pas lu comme présent.
    assert analyser_lignes(tmp_path, [envoy(30, auth_present="true")]) == []


def test_envoy_auth_chaine_false_alerte(tmp_path):
    t = types_par_port(analyser_lignes(tmp_path, [envoy(31)]))
    assert t[31] == {"AUTH_ABSENTE", "INVENTAIRE_OUTILS_EXPOSE"}


def test_envoy_valeurs_nulles_et_nombres(tmp_path):
    # Méthode absente (null), version obsolète : seule la version alerte.
    c = envoy(32, mcp_method_header=None, mcp_protocol_version="2025-06-18")
    t = types_par_port(analyser_lignes(tmp_path, [c]))
    assert t[32] == {"VERSION_PROTOCOLE_OBSOLETE"}


def test_envoy_refus_421_rebinding(tmp_path):
    c = envoy(33, host="evil.attacker.example", status=421,
              upstream_addr=None, auth_present="true")
    alertes = analyser_lignes(tmp_path, [c])
    assert [a["type"] for a in alertes] == ["REBINDING_DNS"]
    assert alertes[0]["refusee_par_proxy"] is True
