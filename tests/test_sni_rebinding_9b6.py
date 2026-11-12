"""
9B.6 : rebinding en HTTPS, nom TLS (SNI) inconnu vers un serveur DÉCLARÉ.

Fixture : un vrai ClientHello (517 octets) émis par notre client curl du labo
vers sentinel-target-mcp-2026-protege (capture du point j de M9.7) ; ni adresse,
ni donnée personnelle.
"""

import os

import constats as k
from mcp_common import alertes_sni_rebinding, extraire_sni
from politique import Politique

ICI = os.path.dirname(os.path.abspath(__file__))
POL = Politique({"serveurs": [{"nom": "protege", "ip": "172.20.10.43", "port": 6402,
                               "noms_dns": ["sentinel-target-mcp-2026-protege"]},
                              {"nom": "par-nom", "port": 7000, "noms_dns": ["mcp.labo.invalid"]}]})


def obs(sni, ip="172.20.10.43", port=6402, ts=1794521427.0):
    return (ts, "172.20.30.9", 40000, ip, port, sni)


def test_extraire_sni_vrai_clienthello():
    with open(os.path.join(ICI, "fixtures", "clienthello_tls.bin"), "rb") as f:
        assert extraire_sni(f.read()) == "sentinel-target-mcp-2026-protege"


def test_extraire_sni_octets_quelconques():
    for d in (b"", b"\x16", b"\x16\x03\x01\x00\x05\x01", b"GET / HTTP/1.1\r\n", bytes(range(256))):
        assert extraire_sni(d) is None            # jamais d'exception


def test_nom_legitime_aucune_alerte():
    assert alertes_sni_rebinding([obs("sentinel-target-mcp-2026-protege")], POL) == []


def test_nom_attaquant_alerte_client():
    a = alertes_sni_rebinding([obs("mcp-rebind.attaquant.invalid")], POL)
    assert len(a) == 1 and a[0]["type"] == "REBINDING_SNI" and a[0]["severite"] == "MOYENNE"
    c = k.construire(a)
    assert [(x["categorie"], x["probleme"]) for x in c] == [("alerte_client", "TENTATIVE_REBINDING")]
    assert "souvent victime d'une page piégée" in c[0]["justification"][0]


def test_serveur_non_declare_ou_sans_politique():
    assert alertes_sni_rebinding([obs("autre.invalid", ip="10.9.9.9", port=443)], POL) == []
    assert alertes_sni_rebinding([obs("mcp-rebind.attaquant.invalid")], None) == []


def test_serveur_declare_par_son_nom_seulement():
    """Sans IP déclarée, le serveur est reconnu parce qu'un nom déclaré a été vu
    vers la même adresse ; un autre nom vers cette adresse est alors suspect."""
    o = [obs("mcp.labo.invalid", ip="10.0.0.7", port=7000),
         obs("mcp-rebind.attaquant.invalid", ip="10.0.0.7", port=7000, ts=1794521430.0)]
    a = alertes_sni_rebinding(o, POL)
    assert [x["sni"] for x in a] == ["mcp-rebind.attaquant.invalid"]
