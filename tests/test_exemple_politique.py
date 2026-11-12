"""La politique d'exemple (docs/ECRIRE_SA_POLITIQUE.md) se charge et produit
les effets que le guide annonce."""

import os

import politique as pm
import sonde_active as sa

RACINE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
EX = os.path.join(RACINE, "policy", "exemple_entreprise.yml")


def test_exemple_se_charge():
    p = pm.Politique.charger(EX)
    assert [s["nom"] for s in p.serveurs] == ["capteurs-laminoir", "maintenance-gmao",
                                              "entrepot-donnees"]
    g, _ = sa.Garde.depuis_politique(EX)
    assert g.actif is False and g.autorise("10.20.3.4") and not g.autorise("8.8.8.8")


def test_effets_annonces_par_le_guide():
    p = pm.Politique.charger(EX)
    serveur, client = ("10.20.1.15", 8443), ("10.20.40.7", 50000)
    base = {"protocole_version": "2026-07-28", "epoque": "moderne"}
    # Outil autorisé : rien ; outil hors liste : OUTIL_NON_AUTORISE.
    ok = pm.alertes_politique_requete(p, serveur, client, "tools/call", base, "lire_capteur",
                                      {"mcp-capteurs.ot.aciesval.invalid"}, "t")
    ko = pm.alertes_politique_requete(p, serveur, client, "tools/call", base, "effacer_tout",
                                      {"mcp-capteurs.ot.aciesval.invalid"}, "t")
    assert ok == [] and [a["type"] for a in ko] == ["OUTIL_NON_AUTORISE"]
    # Version hors liste : VERSION_PROTOCOLE_OBSOLETE.
    vieux = {"protocole_version": "2025-03-26", "epoque": "heritee"}
    v = pm.alertes_politique_requete(p, serveur, client, "tools/list", vieux, None, set(), "t")
    assert [a["type"] for a in v] == ["VERSION_PROTOCOLE_OBSOLETE"]
    # Sortie déclarée PAR ADRESSE (les flux sont vus par adresse) : autorisée ;
    # autre destination ou autre port : non.
    assert p.sortie_autorisee("10.20.1.15", "10.20.1.40", 5432)
    assert not p.sortie_autorisee("10.20.1.15", "10.20.1.40", 22)
    assert not p.sortie_autorisee("10.20.1.15", "203.0.113.9", 443)
