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
# ALERTES, GRAPHE ; PEUPLER=0 pour ne pas appeler Neo4j (tests) ; PY_GLISSANT
# (Python de scripts/fragment_glissant.py, défaut $PY) ; FENETRE_GLISSANTE (s).
# =============================================================================

traiter_fragment() {
    local http="$LOGS_ZEEK/http.log" etat="$LOGS_ZEEK/etat_glissant.json"
    local outil="${PY_GLISSANT:-$PY}"
    [ -f "$http" ] || return 0
    # 9B.2 : fragment = nouvelles lignes + lignes déjà lues des W dernières
    # secondes (recouvrement, FENETRE_GLISSANTE, défaut 60 s), pour que les règles
    # sur plusieurs requêtes (fréquence, hôtes multiples) voient par-dessus la
    # frontière du fragment. Code 1 : rien de nouveau.
    "$outil" scripts/fragment_glissant.py decouper "$http" "$etat" "$LOGS_ZEEK/frag.log" \
        "${FENETRE_GLISSANTE:-60}" || return 0
    # Page neuve : zeek_parser AJOUTE à ces fichiers, il faut donc les vider
    # avant (défaut de M6.7.1, corrigé en M9.7).
    : > "$LOGS_ZEEK/frag-alertes.jsonl"
    : > "$LOGS_ZEEK/frag-graphe.jsonl"
    : > "$LOGS_ZEEK/frag-nouvelles.jsonl"
    "$PY" analyzer/zeek_parser.py "$LOGS_ZEEK/frag.log" -p "$POL" \
        -l "$LOGS_ZEEK/frag-alertes.jsonl" -g "$LOGS_ZEEK/frag-graphe.jsonl" >/dev/null 2>&1 || true
    # Le recouvrement fait recalculer des alertes déjà émises : seules les
    # alertes JAMAIS émises entrent dans le journal (registre dans l'état).
    "$outil" scripts/fragment_glissant.py filtrer "$LOGS_ZEEK/frag-alertes.jsonl" "$etat" \
        "$LOGS_ZEEK/frag-nouvelles.jsonl" >/dev/null
    cat "$LOGS_ZEEK/frag-nouvelles.jsonl" >> "$ALERTES" 2>/dev/null || true
    cat "$LOGS_ZEEK/frag-graphe.jsonl"  >> "$GRAPHE"  2>/dev/null || true
    if [ "${PEUPLER:-1}" != "0" ]; then
        "$PY" analyzer/neo4j_peupler.py "$LOGS_ZEEK/frag-nouvelles.jsonl" \
            "$LOGS_ZEEK/frag-graphe.jsonl" >/dev/null 2>&1 || true
    fi
}
