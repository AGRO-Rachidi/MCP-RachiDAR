# =============================================================================
# MCP-SENTINEL : traitement INCRÉMENTAL du http.log de Zeek pour la démo en
# continu (scripts/demo_continue.sh). Fichier à sourcer, isolé pour être testé
# (tests/test_demo_pipeline.py).
#
# Correctif M9.7 (règle 8, chiffre publié faux) : depuis M6.7.1, la démo
# recopiait à chaque cycle le fragment ENTIER dans le journal cumulatif, alors
# que zeek_parser.py AJOUTE au fichier donné par -l (sans le vider). Chaque
# événement était donc recopié à tous les cycles suivants (run M9.7 : 5 677
# lignes pour 152 événements uniques), puis une dernière fois par le passage
# final qui réanalysait tout le journal. Ici : page NEUVE à chaque cycle
# (fragment vidé AVANT l'analyse) et position de lecture mémorisée dans un
# fichier, pour que le passage final ne traite que les lignes jamais lues.
#
# Variables attendues : LOGS_ZEEK (dossier du http.log de Zeek), PY, POL,
# ALERTES, GRAPHE ; PEUPLER=0 pour ne pas appeler Neo4j (tests).
# =============================================================================

traiter_fragment() {
    local http="$LOGS_ZEEK/http.log" pos="$LOGS_ZEEK/position_lecture"
    [ -f "$http" ] || return 0
    local lu tot
    lu=$(cat "$pos" 2>/dev/null || echo 0)
    tot=$(wc -l < "$http" 2>/dev/null || echo 0)
    [ "$tot" -lt "$lu" ] && lu=0              # rotation ou troncature : on repart du début
    [ "$tot" -gt "$lu" ] || return 0          # rien de nouveau
    tail -n +"$((lu+1))" "$http" | head -n "$((tot-lu))" > "$LOGS_ZEEK/frag.log" 2>/dev/null || true
    echo "$tot" > "$pos"
    # Page neuve : zeek_parser AJOUTE à ces fichiers, il faut donc les vider
    # avant, sinon le fragment contiendrait aussi les cycles précédents.
    : > "$LOGS_ZEEK/frag-alertes.jsonl"
    : > "$LOGS_ZEEK/frag-graphe.jsonl"
    "$PY" analyzer/zeek_parser.py "$LOGS_ZEEK/frag.log" -p "$POL" \
        -l "$LOGS_ZEEK/frag-alertes.jsonl" -g "$LOGS_ZEEK/frag-graphe.jsonl" >/dev/null 2>&1 || true
    cat "$LOGS_ZEEK/frag-alertes.jsonl" >> "$ALERTES" 2>/dev/null || true
    cat "$LOGS_ZEEK/frag-graphe.jsonl"  >> "$GRAPHE"  2>/dev/null || true
    if [ "${PEUPLER:-1}" != "0" ]; then
        "$PY" analyzer/neo4j_peupler.py "$LOGS_ZEEK/frag-alertes.jsonl" \
            "$LOGS_ZEEK/frag-graphe.jsonl" >/dev/null 2>&1 || true
    fi
}
