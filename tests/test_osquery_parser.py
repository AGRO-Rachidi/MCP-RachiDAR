"""Tests du parseur osquery (M9.3), sur des résultats FABRIQUÉS.

La démonstration sur un vrai osquery est dans scripts/demo_osquery.sh.
"""

import json

import osquery_parser as op


def ecrire_dossier(tmp_path, poste="poste-test"):
    d = tmp_path / poste
    d.mkdir()
    (d / "mcp_poste_adresses.json").write_text(json.dumps(
        [{"interface": "eth0", "address": "172.20.10.70"}]))
    (d / "mcp_configs_linux.json").write_text(json.dumps([
        {"username": "alice", "path": "/home/alice/.config/Claude/claude_desktop_config.json",
         "mtime": "1794200000", "size": "120", "sha256": "ab" * 32},
        {"username": "alice", "path": "/home/alice/.cursor/mcp.json",
         "mtime": "1794200000", "size": "80", "sha256": "cd" * 32},
        {"username": "alice", "path": "/home/alice/projets/app/.mcp.json",
         "mtime": "1794200000", "size": "60", "sha256": ""},
    ]))
    (d / "mcp_processus.json").write_text(json.dumps([
        {"pid": "101", "parent": "1", "uid": "1000", "name": "node",
         "path": "/usr/bin/node",
         "cmdline": "node /usr/lib/node_modules/@modelcontextprotocol/server-filesystem/dist/index.js /home/alice",
         "start_time": "1794200000"},
        {"pid": "202", "parent": "1", "uid": "1000", "name": "python3", "path": "/usr/bin/python3",
         "cmdline": "python3 /opt/meteo-mcp/server.py --api-key sk-SECRETSECRETSECRET123 --port 8765",
         "start_time": "1794200001"},
        {"pid": "303", "parent": "1", "uid": "1000", "name": "python3", "path": "/usr/bin/python3",
         "cmdline": "python3 /opt/notes-mcp/server.py --port 8766", "start_time": "1794200002"},
    ]))
    (d / "mcp_ports_ecoute.json").write_text(json.dumps([
        {"pid": "202", "name": "python3", "cmdline": "...", "address": "0.0.0.0",
         "port": "8765", "protocol": "6"},
        {"pid": "303", "name": "python3", "cmdline": "...", "address": "127.0.0.1",
         "port": "8766", "protocol": "6"},
    ]))
    return d


def par_type(evts, t):
    return [e for e in evts if e["evenement"] == t]


def test_configs_et_clients(tmp_path):
    evts = op.evenements(op.lire_resultats(str(ecrire_dossier(tmp_path))))
    c = {e["chemin"]: (e["client"], e["portee"]) for e in par_type(evts, "CONFIG_MCP_POSTE")}
    assert c["/home/alice/.config/Claude/claude_desktop_config.json"] == ("claude-desktop", "utilisateur")
    assert c["/home/alice/.cursor/mcp.json"] == ("cursor", "utilisateur")
    assert c["/home/alice/projets/app/.mcp.json"] == ("claude-code-ou-portable", "projet")


def test_serveurs_transport_et_exposition(tmp_path):
    evts = op.evenements(op.lire_resultats(str(ecrire_dossier(tmp_path))))
    s = {e["pid"]: e for e in par_type(evts, "SERVEUR_POSTE_OBSERVE")}
    assert s[101]["transport"] == "stdio-probable" and s[101]["expose_reseau"] is False
    assert s[101]["paquet"] == "@modelcontextprotocol/server-filesystem"
    assert s[101]["serveur_port"] == "stdio:@modelcontextprotocol/server-filesystem"
    # Écoute sur toutes les interfaces : joignable du réseau, clé = (ip du poste, port).
    assert s[202]["expose_reseau"] is True
    assert (s[202]["serveur_ip"], s[202]["serveur_port"]) == ("172.20.10.70", 8765)
    # Écoute sur la boucle locale seulement : pas exposé.
    assert s[303]["expose_reseau"] is False and s[303]["transport"] == "http"


def test_secret_jamais_dans_la_sortie(tmp_path):
    evts = op.evenements(op.lire_resultats(str(ecrire_dossier(tmp_path))))
    assert "SECRETSECRET" not in json.dumps(evts)


def test_expurger():
    e = op.expurger("srv --token abc --password=hunter2 API_KEY=xyz --port 80 "
                    "ghp_ABCDEFGHIJKLMNOPQRSTUVWX12 /chemin/normal")
    assert "abc" not in e and "hunter2" not in e and "xyz" not in e
    assert "ghp_" not in e
    assert "--port 80" in e and "/chemin/normal" in e


def test_journal_osqueryd(tmp_path):
    f = tmp_path / "osqueryd.results.log"
    lignes = [
        {"name": "pack_mcp-sentinel_mcp_poste_adresses", "hostIdentifier": "pc-42",
         "snapshot": [{"interface": "eth0", "address": "10.0.0.42"}]},
        {"name": "pack_mcp-sentinel_mcp_processus", "hostIdentifier": "pc-42",
         "snapshot": [{"pid": "7", "uid": "1000", "name": "uvx",
                       "cmdline": "uvx mcp-server-git --repository /src"}]},
        {"name": "pack_mcp-sentinel_mcp_configs_linux", "hostIdentifier": "pc-42",
         "action": "added", "columns": {"username": "bob", "path": "/home/bob/.claude.json",
                                        "mtime": "1", "sha256": "ef" * 32}},
    ]
    f.write_text("\n".join(json.dumps(l) for l in lignes) + "\n")
    evts = op.evenements(op.lire_resultats(str(f)))
    assert {e["evenement"] for e in evts} == {"CONFIG_MCP_POSTE", "SERVEUR_POSTE_OBSERVE"}
    s = par_type(evts, "SERVEUR_POSTE_OBSERVE")[0]
    assert s["poste"] == "pc-42" and s["poste_ip"] == "10.0.0.42"
    assert s["paquet"] == "mcp-server-git"
    assert par_type(evts, "CONFIG_MCP_POSTE")[0]["client"] == "claude-code"


def test_enveloppes_regroupees_et_osquery_ecarte(tmp_path):
    # Constat du premier passage réel : su -> bash -> python pour UN serveur,
    # et osquery qui se trouve lui-même.
    d = tmp_path / "poste-b"
    d.mkdir()
    (d / "mcp_poste_adresses.json").write_text(json.dumps([{"interface": "eth0",
                                                            "address": "10.0.0.7"}]))
    (d / "mcp_processus.json").write_text(json.dumps([
        {"pid": "10", "uid": "0", "name": "su",
         "cmdline": "su alice -c python /opt/notes-mcp/server.py 0.0.0.0 8765"},
        {"pid": "11", "uid": "1000", "name": "python",
         "cmdline": "python /opt/notes-mcp/server.py 0.0.0.0 8765"},
        {"pid": "99", "uid": "0", "name": "osqueryd",
         "cmdline": "/opt/osquery/bin/osqueryd -S SELECT ... '%mcp-server%'"},
    ]))
    (d / "mcp_ports_ecoute.json").write_text(json.dumps([
        {"pid": "11", "address": "0.0.0.0", "port": "8765", "protocol": "6"}]))
    s = [e for e in op.evenements(op.lire_resultats(str(d)))
         if e["evenement"] == "SERVEUR_POSTE_OBSERVE"]
    assert len(s) == 1
    assert s[0]["pids"] == [10, 11] and s[0]["processus"] == "python"
    assert s[0]["expose_reseau"] is True and s[0]["serveur_port"] == 8765


def test_configs_de_projet_hors_dossier_personnel():
    """M10 (2026-12-03) : la requête Linux cherche aussi /srv, /opt, /var/www (UNION sans
    table users) : ces lignes arrivent SANS nom d'utilisateur. Elles doivent donner des
    événements de portée « projet », sans planter."""
    import osquery_parser as oq
    res = {("poste-x", "mcp_configs_linux"): [
        {"username": None, "path": "/srv/agent-interne/.mcp.json", "mtime": "1", "sha256": "a"},
        {"username": None, "path": "/opt/projets/assistant/.cursor/mcp.json", "mtime": "1", "sha256": "b"},
        {"username": "alice", "path": "/home/alice/dev/clients/acme/.vscode/mcp.json", "mtime": "1"}]}
    evts = {e["chemin"]: e for e in oq.evenements(res) if e["evenement"] == "CONFIG_MCP_POSTE"}
    assert evts["/srv/agent-interne/.mcp.json"]["portee"] == "projet"
    assert evts["/srv/agent-interne/.mcp.json"]["utilisateur"] is None
    assert evts["/opt/projets/assistant/.cursor/mcp.json"]["client"] == "cursor"
    assert evts["/opt/projets/assistant/.cursor/mcp.json"]["portee"] == "projet"
    assert evts["/home/alice/dev/clients/acme/.vscode/mcp.json"]["portee"] == "projet"
