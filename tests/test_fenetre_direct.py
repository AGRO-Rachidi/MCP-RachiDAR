"""Capture en direct : ce qui est à cheval sur deux fichiers de 30 s (rapport humain, H8)."""
import json
import os

import pytest
from test_pentest_logique import LISTE, OK, Echange, reponse, requete

import mcp_fingerprint as mf
import rachidar_live as rl


def derouler(tmp_path, morceaux):
    """Joue les fichiers l'un après l'autre comme le fait la capture en direct."""
    from scapy.all import wrpcap
    al, gr = str(tmp_path / "a.log"), str(tmp_path / "g.log")
    precedent, traces = None, []
    for i, paquets in enumerate(morceaux):
        f = str(tmp_path / f"mcp-{i}.pcap")
        wrpcap(f, paquets)
        rl.analyser_fenetre(mf, f, precedent, str(tmp_path), al, gr, None)
        precedent = f
        traces.append([json.loads(x) for x in open(al, encoding="utf-8")] if os.path.exists(al) else [])
    return traces


def test_rafale_a_cheval_sur_deux_fichiers(tmp_path):
    e = Echange()
    for _ in range(24):                       # seuil : 18 en 10 s ; 12 par fichier seulement
        e.envoi("c", requete(LISTE))
        e.envoi("s", reponse(OK))
    milieu = len(e.paquets) // 2
    avant, apres = derouler(tmp_path, [e.paquets[:milieu], e.paquets[milieu:]])
    assert not [a for a in avant if a["type"] == "FREQUENCE_ANORMALE"]
    assert [a for a in apres if a["type"] == "FREQUENCE_ANORMALE"]


def test_reponse_dans_le_fichier_suivant(tmp_path):
    e = Echange()
    e.envoi("c", requete(LISTE))
    coupe = len(e.paquets)
    e.envoi("s", reponse(OK))
    avant, apres = derouler(tmp_path, [e.paquets[:coupe], e.paquets[coupe:]])
    auth = lambda t: [a["resultat"] for a in t if a["type"] == "AUTH_ABSENTE"]
    assert auth(avant) == ["INCONNU"]
    assert auth(apres) == ["INCONNU", "ACCEPTE"]


def test_rien_n_est_ecrit_deux_fois_ni_perdu(tmp_path):
    e = Echange()
    for _ in range(6):                        # six requêtes identiques dans la même seconde
        e.envoi("c", requete(LISTE))
        e.envoi("s", reponse(OK))
    e2 = Echange()
    e2.t += 60
    t = derouler(tmp_path, [e.paquets, e2.paquets, e2.paquets[:1]])
    assert len([a for a in t[0] if a["type"] == "AUTH_ABSENTE"]) == 6
    assert len(t[2]) == len(t[0])


def test_fichiers_incompatibles_analyses_seuls(tmp_path):
    a, b = tmp_path / "a", tmp_path / "b"
    a.write_bytes(b"pas une capture")
    b.write_bytes(b"\xd4\xc3\xb2\xa1" + b"\0" * 20)
    assert rl.coller(str(a), str(b), str(tmp_path)) is None
    assert rl.coller(str(tmp_path / "absent"), str(b), str(tmp_path)) is None


@pytest.mark.parametrize("contenu", ["[]", "{", '"x"'])
def test_memoire_abimee_ignoree(tmp_path, contenu):
    (tmp_path / "fenetre.json").write_text(contenu)
    e = Echange()
    e.envoi("c", requete(LISTE))
    assert derouler(tmp_path, [e.paquets])[0]


@pytest.mark.skipif(os.geteuid() == 0, reason="l'outil refuse volontairement de tourner en root")
def test_lancement_complet_sans_tcpdump(tmp_path, monkeypatch):
    """Boucle réelle (un processus par fichier), tcpdump remplacé par un programme qui a fini."""
    import argparse
    from scapy.all import wrpcap
    dossier = tmp_path / "capture"
    vrai = rl.subprocess.Popen
    e = Echange()
    for _ in range(24):
        e.envoi("c", requete(LISTE))
        e.envoi("s", reponse(OK))
    m = len(e.paquets) // 2

    def faux(cmd, *a, **k):
        if cmd[0] != "faux":
            return vrai(cmd, *a, **k)
        wrpcap(str(dossier / "mcp-1.pcap"), e.paquets[:m])
        wrpcap(str(dossier / "mcp-2.pcap"), e.paquets[m:])
        return vrai(["true"])
    monkeypatch.setattr(rl, "construire_commande_tcpdump", lambda a: ["faux"])
    monkeypatch.setattr(rl.subprocess, "Popen", faux)
    args = argparse.Namespace(dry_run=False, outdir=str(dossier), iface="lo", rotate=30, filter="tcp",
                              logfile=str(tmp_path / "a.log"), graphlog=str(tmp_path / "g.log"),
                              tls_logfile=None, politique=None, sni_indice="mcp", purge=True)
    assert rl.executer_lancement(args) == 0
    types = [json.loads(x)["type"] for x in open(tmp_path / "a.log", encoding="utf-8")]
    assert "FREQUENCE_ANORMALE" in types
    assert [f for f in os.listdir(dossier) if f != "fenetre.json"] == []     # tout est purgé


def test_inventaire_ne_compte_pas_deux_fois(tmp_path):
    """Relire le fichier précédent ne doit pas gonfler le nombre de requêtes du serveur."""
    e = Echange()
    for i in range(6):
        e.envoi("c", requete(LISTE))
        e.envoi("s", reponse(OK))
        if i == 1:
            coupe = len(e.paquets)
            e.t += 2
    derouler(tmp_path, [e.paquets[:coupe], e.paquets[coupe:]])
    g = [json.loads(x) for x in open(tmp_path / "g.log", encoding="utf-8")]
    assert [o["nb_requetes"] for o in g if o["evenement"] == "SERVEUR_OBSERVE"] == [2, 4]


@pytest.mark.parametrize("entree,par,nb", [
    ({"ip": "10.0.0.7"}, "adresse seule", 2),
    ({"noms_dns": ["capteurs.interne"]}, "nom", 2),
    ({"ip": "10.0.0.7", "port": 9000}, "adresse et port", 0)])
def test_h9_autorisation_partagee(entree, par, nb):
    import constats as cst
    import politique as pol
    from mcp_common import evenement_serveur_observe as obs
    p = pol.Politique({"serveurs": [{"nom": "capteurs", **entree}]})
    hotes = ["capteurs.interne:9000"]
    assert p.reconnaitre("10.0.0.7", 9000, hotes) == {"declare": True, "entree": "capteurs", "reconnu_par": par}
    graphe = [obs("10.0.0.7", port, 1e9, 1e9, 1, "x", **p.reconnaitre("10.0.0.7", port, hotes))
              for port in (9000, 9001)]
    cs = [c for c in cst.construire([], graphe, None) if c["probleme"] == "AUTORISATION_PARTAGEE"]
    assert len(cs) == nb and all(c["severite"] == "MOYENNE" for c in cs)
    # Un seul serveur derrière l'entrée : rien à signaler.
    assert not [c for c in cst.construire([], graphe[:1], None) if c["probleme"] == "AUTORISATION_PARTAGEE"]


@pytest.mark.parametrize("valeur", [None, 3, [], {}, "nom"])
def test_h9_graphe_altere_ne_plante_pas(valeur):
    import constats as cst
    cst.construire([], [{"evenement": "SERVEUR_OBSERVE", "reconnu_par": valeur, "entree": valeur,
                         "serveur_ip": valeur, "serveur_port": valeur, "timestamp": valeur}] * 2, None)
