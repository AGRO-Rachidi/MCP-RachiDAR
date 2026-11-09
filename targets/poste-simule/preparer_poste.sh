#!/usr/bin/env bash
# =============================================================================
# Prépare le poste simulé (M9.3) puis interroge osquery avec le pack.
# Exécuté DANS le conteneur, en root (osquery lit les processus de tous les
# utilisateurs, comme sur un vrai poste géré). Sorties : /sortie/<poste>/.
# Faux secrets de test (« NEPASCOPIER ») : on vérifie ensuite qu'ils
# n'apparaissent nulle part dans les sorties.
# =============================================================================
set -u
H=/home/alice
FAUX="sk-test-NEPASCOPIER-1234567890abcdef"

# --- 1. Fichiers de configuration des clients MCP (chemins documentés) -------
install -d -o alice -g alice "$H/.config/Claude" "$H/.cursor" "$H/.config/Code/User" \
    "$H/projets/appli/.vscode" "$H/projets/appli"
cat > "$H/.config/Claude/claude_desktop_config.json" <<EOF
{"mcpServers": {"meteo": {"command": "python", "args": ["/opt/meteo-mcp/server.py"],
 "env": {"METEO_API_KEY": "$FAUX"}}}}
EOF
cat > "$H/.cursor/mcp.json" <<EOF
{"mcpServers": {"notes": {"url": "http://127.0.0.1:8765/mcp", "headers": {"Authorization": "Bearer $FAUX"}}}}
EOF
cat > "$H/.config/Code/User/mcp.json" <<EOF
{"servers": {"agenda": {"type": "http", "url": "http://127.0.0.1:8766/mcp"}}}
EOF
cat > "$H/projets/appli/.mcp.json" <<EOF
{"mcpServers": {"notes": {"type": "http", "url": "http://127.0.0.1:8765/mcp"}}}
EOF
cat > "$H/.claude.json" <<EOF
{"mcpServers": {"meteo": {"command": "python", "args": ["/opt/meteo-mcp/server.py"]}}}
EOF
chown -R alice:alice "$H"

# --- 2. Vrais serveurs MCP lancés sous l'identité d'alice, et deux leurres ----
su alice -c "tail -f /dev/null | python /opt/meteo-mcp/server.py" >/dev/null 2>&1 &
su alice -c "python /opt/notes-mcp/server.py 0.0.0.0 8765 --api-key $FAUX" >/dev/null 2>&1 &
su alice -c "python /opt/agenda-mcp/server.py 127.0.0.1 8766" >/dev/null 2>&1 &
# Leurre 1 : service HTTP ordinaire, ne doit PAS être retenu.
su alice -c "python -m http.server 9000" >/dev/null 2>&1 &
# Leurre 2 : processus quelconque dont un ARGUMENT contient « -mcp- » : faux
# positif attendu de l'heuristique par ligne de commande (mesuré, pas caché).
su alice -c "python -c 'import time; time.sleep(9999)' rapport-mcp-mensuel.pdf" >/dev/null 2>&1 &
for _ in $(seq 1 30); do
    python - <<'EOF' && break
import socket, sys
for p in (8765, 8766, 9000):
    try:
        socket.create_connection(("127.0.0.1", p), timeout=1).close()
    except OSError:
        sys.exit(1)
EOF
    sleep 1
done

# --- 3. Interrogation osquery, une requête du pack à la fois ------------------
POSTE=$(hostname)
mkdir -p "/sortie/$POSTE"
python - "$POSTE" <<'EOF'
import json, subprocess, sys
poste = sys.argv[1]
pack = json.load(open("/pack/mcp_sentinel_pack.conf", encoding="utf-8"))
for nom, q in pack["queries"].items():
    if q["platform"] not in ("linux", "posix"):
        continue                    # variantes darwin / windows : non testées ici
    r = subprocess.run(["/opt/osquery/bin/osqueryd", "-S", "--json", q["query"]],
                       capture_output=True, text=True, timeout=120)
    if r.returncode != 0:
        print(f"[ERREUR] {nom} : {r.stderr.strip()[:300]}")
        continue
    open(f"/sortie/{poste}/{nom}.json", "w").write(r.stdout)
    print(f"{nom:22} {len(json.loads(r.stdout or '[]'))} ligne(s)")
EOF
