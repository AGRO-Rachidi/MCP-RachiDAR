"""Tests de la couche de constats (M9.7) : le PRINCIPE du superviseur, case par case."""

import constats as k

S = ("172.20.10.41", 6400)


def ev(type_, resultat, methode="tools/list", code=None, client="172.20.30.9", **autres):
    code = code if code is not None else {"ACCEPTE": 200, "REFUS_AUTH": 401,
                                         "ERREUR": 400, "INCONNU": None}[resultat]
    e = {"type": type_, "resultat": resultat, "methode": methode, "code_http": code,
         "serveur_ip": S[0], "serveur_port": S[1], "client_ip": client,
         "timestamp": "2026-11-10T10:00:00+00:00"}
    e.update(autres)
    return e


def par_cat(res, cat):
    return [c for c in res if c["categorie"] == cat]


def test_parcours_oauth_zero_alerte():
    # Requête sans jeton -> 401 (événements bruts AUTH_ABSENTE et INVENTAIRE), puis
    # requêtes authentifiées (aucun événement). Attendu : AUCUNE alerte.
    res = k.construire([ev("AUTH_ABSENTE", "REFUS_AUTH"),
                        ev("INVENTAIRE_OUTILS_EXPOSE", "REFUS_AUTH")])
    assert par_cat(res, "constat") == [] and par_cat(res, "alerte_client") == []
    inv = par_cat(res, "inventaire")
    assert [c["probleme"] for c in inv] == ["SERVEUR_PROTEGE"]
    assert inv[0]["severite"] == "INFO"


def test_auth_et_inventaire_un_seul_constat():
    res = k.construire([ev("AUTH_ABSENTE", "ACCEPTE", "initialize"),
                        ev("AUTH_ABSENTE", "ACCEPTE", "tools/list"),
                        ev("INVENTAIRE_OUTILS_EXPOSE", "ACCEPTE", "tools/list")])
    c = par_cat(res, "constat")
    assert len(c) == 1 and c[0]["probleme"] == "ACCES_SANS_AUTH"
    assert c[0]["severite"] == "HAUTE" and c[0]["nb_evenements"] == 3
    assert c[0]["evenements_bruts"] == {"AUTH_ABSENTE": 2, "INVENTAIRE_OUTILS_EXPOSE": 1}


def test_gravite_pire_preuve():
    assert par_cat(k.construire([ev("AUTH_ABSENTE", "ACCEPTE", "initialize")]),
                   "constat")[0]["severite"] == "MOYENNE"
    assert par_cat(k.construire([ev("AUTH_ABSENTE", "ACCEPTE", "initialize"),
                                 ev("AUTH_ABSENTE", "ACCEPTE", "tools/call")]),
                   "constat")[0]["severite"] == "CRITIQUE"


def test_inconnu_inventaire_info():
    res = k.construire([ev("AUTH_ABSENTE", "INCONNU")])
    # Pentest L12 (2026-12-16) : une réponse NON VUE à tools/list n'est pas une bonne
    # nouvelle ; avant, ce cas était rangé dans l'inventaire, invisible en ligne de commande.
    assert [(c["categorie"], c["probleme"], c["severite"]) for c in res] == [
        ("constat", "ACCES_RESULTAT_NON_VU", "MOYENNE")]
    # Un accès PROUVÉ sur le même serveur absorbe le doute.
    res = k.construire([ev("AUTH_ABSENTE", "INCONNU"), ev("AUTH_ABSENTE", "ACCEPTE")])
    assert [c["probleme"] for c in res] == ["ACCES_SANS_AUTH"]


def test_erreur_cas_par_cas():
    # Erreur JSON-RPC en 2xx : requête TRAITÉE sans barrière -> constat BASSE.
    traitee = k.construire([ev("AUTH_ABSENTE", "ERREUR", code=200)])
    assert [(c["probleme"], c["severite"]) for c in traitee] == [("ACCES_SANS_AUTH", "BASSE")]
    # 404 : la couche MCP n'est pas atteinte -> non conclusif, inventaire.
    assert par_cat(k.construire([ev("AUTH_ABSENTE", "ERREUR", code=404)]), "constat") == []


def test_rebinding_accepte_serveur_refuse_client():
    acc = k.construire([ev("REBINDING_DNS", "ACCEPTE")])
    assert [(c["categorie"], c["cible"], c["severite"]) for c in acc] == \
        [("constat", "172.20.10.41:6400", "HAUTE")]
    ref = k.construire([ev("REBINDING_DNS", "ERREUR", code=421, client="10.6.6.6")])
    assert [(c["categorie"], c["cible"], c["severite"]) for c in ref] == \
        [("alerte_client", "10.6.6.6", "MOYENNE")]
    proxy = k.construire([ev("REBINDING_DNS", "ERREUR", code=421, refusee_par_proxy=True)])
    assert proxy[0]["probleme"] == "TENTATIVE_REBINDING"


def test_hotes_multiples_rattache_au_rebinding():
    res = k.construire([ev("REBINDING_DNS", "ACCEPTE"),
                        {"type": "HOTES_MULTIPLES", "resultat": "ACCEPTE",
                         "serveur_ip": S[0], "serveur_port": S[1]}])
    assert len(res) == 1 and res[0]["evenements_bruts"]["HOTES_MULTIPLES"] == 1
    seul = k.construire([{"type": "HOTES_MULTIPLES", "resultat": "ACCEPTE",
                          "serveur_ip": S[0], "serveur_port": S[1]}])
    assert seul[0]["categorie"] == "inventaire"


def test_desync_accepte_serveur_refuse_client():
    assert k.construire([ev("DESYNC_EN_TETE_CORPS", "ACCEPTE")])[0]["probleme"] == "DESYNC_ACCEPTEE"
    r = k.construire([ev("DESYNC_EN_TETE_CORPS", "ERREUR", code=400)])[0]
    assert (r["probleme"], r["rattachement"]) == ("TENTATIVE_DESYNC", "client")


def test_version_refusee_serveur_sain():
    r = k.construire([ev("VERSION_PROTOCOLE_OBSOLETE", "REFUS_AUTH")])
    assert r[0]["categorie"] == "inventaire"


def test_preuves_outils_sans_arguments():
    graphe = [{"evenement": "OUTIL_EXPOSE", "outil": "echo", "serveur_ip": S[0], "serveur_port": S[1]},
              {"evenement": "OUTIL_INVOQUE", "outil": "lire_capteur", "arguments": {"secret": "x"},
               "serveur_ip": S[0], "serveur_port": S[1]}]
    c = k.construire([ev("AUTH_ABSENTE", "ACCEPTE", "tools/call")], graphe)[0]
    assert c["outils_listes"] == ["echo"] and c["outils_appeles"] == ["lire_capteur"]
    assert "secret" not in str(c)


def test_tout_type_connu_est_classe():
    # Garde-fou : aucun type d'événement des sondes n'est oublié par la table.
    for t in ("AUTH_ABSENTE", "INVENTAIRE_OUTILS_EXPOSE", "REBINDING_DNS", "DESYNC_EN_TETE_CORPS",
              "OUTIL_NON_AUTORISE", "SERVEUR_NON_DECLARE", "VERSION_PROTOCOLE_OBSOLETE",
              "FREQUENCE_ANORMALE", "HOTES_MULTIPLES", "CONNECTIVITE_SORTANTE_NON_DECLAREE",
              "MCP_EXTERNE_UTILISE", "MCP_EXTERNE_INVENTAIRE", "MCP_TLS_OBSERVE"):
        for r in ("ACCEPTE", "REFUS_AUTH", "ERREUR", "INCONNU"):
            assert k.classer(ev(t, r)) is not None, (t, r)


def test_erreur_400_apres_barrieres():
    # 400 sans jeton : refus du contenu APRÈS l'authentification (SDK Python).
    r = k.construire([ev("AUTH_ABSENTE", "ERREUR", code=400)])
    assert [(c["probleme"], c["severite"]) for c in r] == [("ACCES_SANS_AUTH", "BASSE")]
    rb = k.construire([ev("REBINDING_DNS", "ERREUR", code=400)])
    assert [(c["probleme"], c["severite"]) for c in rb] == [("REBINDING_CONFIRME", "MOYENNE")]


def test_protege_seulement_sans_aucun_succes():
    # Cas réel M9.6 : 401 sur server/discover, mais tools/list accepté sans jeton.
    res = k.construire([ev("AUTH_ABSENTE", "REFUS_AUTH", "server/discover"),
                        ev("AUTH_ABSENTE", "ACCEPTE", "tools/list")])
    assert [c["probleme"] for c in res] == ["ACCES_SANS_AUTH"]
    assert any("protection partielle" in j for j in res[0]["justification"])


def test_421_ne_prouve_pas_une_protection_d_authentification():
    # Défaut trouvé en relisant le tableau généré : un 421 (Host refusé) était
    # pris pour un serveur « protégé ».
    r = k.construire([ev("AUTH_ABSENTE", "ERREUR", code=421)])
    assert [c["probleme"] for c in r] == ["AUTH_NON_CONCLUSIVE"]


def test_formulation_poste_a_verifier_9b7():
    """9B.7 : une tentative refusée désigne un poste À VÉRIFIER, le plus souvent
    victime d'une page piégée ; jamais un « client suspect »."""
    reb = k.classer(ev("REBINDING_DNS", "REFUS_AUTH", code=403))
    des = k.classer(ev("DESYNC_EN_TETE_CORPS", "ERREUR", code=400))
    assert reb[0] == "TENTATIVE_REBINDING" and des[0] == "TENTATIVE_DESYNC"
    assert "souvent victime d'une page piégée" in reb[2]
    assert "poste à vérifier" in des[2]
    assert all("suspect" not in v[2] for v in (reb, des))


def _requete(t, code, port=50001):
    """Même requête vue par deux règles : mêmes poste, port source, serveur, instant."""
    return ev(t, "REFUS_AUTH", code=code, client_port=port, timestamp="2026-11-12T21:56:12")


def test_403_de_host_ne_prouve_pas_l_authentification_9b4():
    """9B.4 (mesuré) : un SDK TypeScript officiel OUVERT refuse un Host inconnu
    par 403 ; la requête n'est PAS une preuve que le serveur exige un jeton."""
    c = k.construire([_requete("AUTH_ABSENTE", 403), _requete("REBINDING_DNS", 403)])
    probs = {x["probleme"] for x in c}
    assert "SERVEUR_PROTEGE" not in probs
    assert {"AUTH_NON_CONCLUSIVE", "TENTATIVE_REBINDING"} <= probs


def test_401_sur_host_usurpe_reste_une_preuve_9b4():
    """Le SDK Python vérifie le jeton AVANT le Host : son 401 prouve l'authentification."""
    c = k.construire([_requete("AUTH_ABSENTE", 401), _requete("REBINDING_DNS", 401)])
    assert "SERVEUR_PROTEGE" in {x["probleme"] for x in c}
