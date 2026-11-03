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
AMONT = "172.20.10.40:6400"          # serveur déclaré (port 6400) dans la politique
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
    assert (a["serveur_ip"], a["serveur_port"]) == ("172.20.10.40", 6400)
