"""
9B.3 : événements SIEM à la CRÉATION, à la HAUSSE de sévérité et à la CLÔTURE
d'un constat ; rien d'autre (un SIEM lit des événements, pas des états).
"""

from transitions_constats import transitions

J = 24 * 3600


def c(id_, sev="HAUTE", derniere="2026-11-12T10:00:00+00:00", cat="constat"):
    return {"id": id_, "categorie": cat, "probleme": "ACCES_SANS_AUTH", "severite": sev,
            "cible": "172.20.10.41:6400", "derniere": derniere}


def types(evts):
    return [(e["id"], e["transition"]) for e in evts]


def test_deux_passages_identiques_aucun_doublon():
    e1, etat = transitions([c("a")], {}, "2026-11-12T10:05:00+00:00")
    e2, etat = transitions([c("a")], etat, "2026-11-12T10:10:00+00:00")
    assert types(e1) == [("a", "CREATION")] and e2 == []


def test_hausse_de_severite():
    _, etat = transitions([c("a", "HAUTE")], {}, "2026-11-12T10:05:00+00:00")
    e, etat = transitions([c("a", "CRITIQUE")], etat, "2026-11-12T10:06:00+00:00")
    assert types(e) == [("a", "HAUSSE")] and e[0]["severite_precedente"] == "HAUTE"
    e, _ = transitions([c("a", "HAUTE")], etat, "2026-11-12T10:07:00+00:00")
    assert e == []                                    # une baisse n'est pas signalée


def test_cloture_par_inactivite_puis_reouverture_sur_nouvelle_preuve():
    _, etat = transitions([c("a")], {}, "2026-11-12T10:05:00+00:00")
    e, etat = transitions([c("a")], etat, "2026-11-13T11:00:00+00:00", J)
    assert types(e) == [("a", "CLOTURE")] and e[0]["motif"] == "inactif"
    e, etat = transitions([c("a")], etat, "2026-11-13T12:00:00+00:00", J)
    assert e == []                                    # clos, aucune nouvelle preuve
    e, _ = transitions([c("a", derniere="2026-11-13T12:30:00+00:00")], etat,
                       "2026-11-13T12:31:00+00:00", J)
    assert types(e) == [("a", "CREATION")]


def test_cloture_si_disparu_et_inventaire_jamais_envoye():
    _, etat = transitions([c("a"), c("i", "INFO", cat="inventaire")], {}, "2026-11-12T10:05:00+00:00")
    assert "i" not in etat
    e, _ = transitions([], etat, "2026-11-12T10:06:00+00:00")
    assert types(e) == [("a", "CLOTURE")] and e[0]["motif"] == "disparu"


def test_h5_source_changee_aucune_cloture_disparu():
    """Rapport humain H5 : un constat absent d'une AUTRE analyse n'est pas « disparu »."""
    import transitions_constats as tc
    c = {"id": "x", "severite": "HAUTE", "derniere": "2026-12-15T00:00:00Z", "probleme": "P",
         "cible": "10.0.0.1:80", "libelle": "l"}
    evts, etat = tc.transitions([c], {}, "2026-12-15T00:01:00Z")
    evts, etat = tc.transitions([], etat, "2026-12-15T00:02:00Z", cloture_disparu=False)
    assert evts == [] and etat["x"]["ouvert"]
