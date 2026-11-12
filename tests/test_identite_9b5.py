"""
9B.5 : identité du serveur dans la clé d'un constat.

Deux logiciels différents qui se succèdent à la même adresse (constaté en M9.6 :
s14 et s25 sur 127.0.0.1:3000) ne doivent plus être confondus quand leur
identité est VISIBLE (nom et version annoncés, empreinte du certificat,
empreinte de la liste d'outils). Un serveur à identité unique garde la clé et
l'identifiant de constat d'avant (non-régression).
"""

import json

import constats as k
import zeek_parser as z

SRV = ("172.20.10.47", 6400)


def evt(ts, port, methode="tools/list"):
    return {"type": "AUTH_ABSENTE", "resultat": "ACCEPTE", "methode": methode, "code_http": 200,
            "serveur_ip": SRV[0], "serveur_port": SRV[1], "client_ip": "172.20.30.242",
            "client_port": port, "timestamp": ts}


def ident(ts, port, **valeurs):
    return {"evenement": "IDENTITE_SERVEUR", "timestamp": ts, "serveur_ip": SRV[0],
            "serveur_port": SRV[1], "client_ip": "172.20.30.242", "client_port": port, **valeurs}


def outil(ts, nom):
    return {"evenement": "OUTIL_EXPOSE", "timestamp": ts, "outil": nom,
            "serveur_ip": SRV[0], "serveur_port": SRV[1]}


def test_deux_identites_deux_constats_et_serveur_remplace():
    ev = [evt("2026-11-12T10:00:01", 40001), evt("2026-11-12T10:05:01", 40002)]
    gr = [ident("2026-11-12T10:00:01", 40001, nom="serveur-python"),
          outil("2026-11-12T10:00:01", "lire_capteur"),
          ident("2026-11-12T10:05:01", 40002, nom="serveur-typescript", version="1.0.0"),
          outil("2026-11-12T10:05:01", "echo")]
    c = k.construire(ev, gr)
    acces = [x for x in c if x["probleme"] == "ACCES_SANS_AUTH"]
    assert len(acces) == 2 and len({x["id"] for x in acces}) == 2
    assert {tuple(x["outils_listes"]) for x in acces} == {("lire_capteur",), ("echo",)}
    remp = [x for x in c if x["probleme"] == "SERVEUR_REMPLACE"]
    assert len(remp) == 1 and remp[0]["categorie"] == "inventaire"
    assert "serveur-python" in remp[0]["justification"][0]
    assert "serveur-typescript" in remp[0]["justification"][0]


def test_identite_unique_identifiant_inchange():
    ev = [evt("2026-11-12T10:00:01", 40001), evt("2026-11-12T10:00:05", 40003)]
    sans = k.construire(ev)
    avec = k.construire(ev, [ident("2026-11-12T10:00:01", 40001, nom="serveur-python")])
    assert [x["id"] for x in sans] == [x["id"] for x in avec]
    assert avec[0]["identite"] == {"nom": "serveur-python"}
    assert not [x for x in avec if x["probleme"] == "SERVEUR_REMPLACE"]


def test_rattachement_par_connexion():
    """La requête d'une connexion est rattachée à l'identité vue sur CETTE
    connexion, même si son horodatage précède l'annonce (requête puis réponse)."""
    ev = [evt("2026-11-12T10:00:01", 40001),
          evt("2026-11-12T10:04:59", 40002, methode="tools/call")]   # avant l'annonce de B
    gr = [ident("2026-11-12T10:00:01", 40001, nom="A"),
          ident("2026-11-12T10:05:00", 40002, nom="B")]
    c = {x["identite"]["nom"]: x for x in k.construire(ev, gr) if x["probleme"] == "ACCES_SANS_AUTH"}
    assert c["B"]["severite"] == "CRITIQUE" and c["A"]["severite"] == "HAUTE"


def test_certificat_tls12_seulement(tmp_path):
    """Zeek ne voit l'empreinte du certificat qu'en TLS 1.2 (chiffré en TLS 1.3)."""
    lignes = [
        {"ts": 1794521427.11, "id.orig_h": "172.20.30.241", "id.orig_p": 34616,
         "id.resp_h": "172.20.10.43", "id.resp_p": 6402, "version": "TLSv12",
         "cert_chain_fps": ["c59fcda0e7a75047a3b99685b7478120d8e79b95a562edc20a89f8dbeb2552f5"]},
        {"ts": 1794521427.20, "id.orig_h": "172.20.30.241", "id.orig_p": 34618,
         "id.resp_h": "172.20.10.43", "id.resp_p": 6402, "version": "TLSv13"},
    ]
    (tmp_path / "ssl.log").write_text("\n".join(json.dumps(x) for x in lignes) + "\n")
    ids = z.identites_certificat(str(tmp_path / "http.log"))
    assert len(ids) == 1 and ids[0]["empreinte_certificat"] == "c59fcda0e7a75047"
    assert ids[0]["serveur_port"] == 6402
