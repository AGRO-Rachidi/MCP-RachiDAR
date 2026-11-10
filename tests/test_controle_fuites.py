"""Tests du contrôle des fuites (scripts/controle_fuites.py) : il doit attraper
des fuites FABRIQUÉES, et laisser passer le trafic du laboratoire."""

import importlib.util
import os
import struct

ICI = os.path.dirname(os.path.abspath(__file__))
_spec = importlib.util.spec_from_file_location(
    "controle_fuites", os.path.join(ICI, "..", "scripts", "controle_fuites.py"))
cf = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(cf)


def pcap(tmp_path, mac_src, ip_src, ip_dst="172.20.10.41"):
    """PCAP minimal : une trame Ethernet + IPv4 (sans charge utile)."""
    ip = bytes([0x45, 0, 0, 20, 0, 0, 0, 0, 64, 6, 0, 0]) + \
        bytes(map(int, ip_src.split("."))) + bytes(map(int, ip_dst.split(".")))
    trame = b"\xff" * 6 + bytes.fromhex(mac_src.replace(":", "")) + b"\x08\x00" + ip
    f = tmp_path / "t.pcap"
    f.write_bytes(struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1)
                  + struct.pack("<IIII", 0, 0, len(trame), len(trame)) + trame)
    return str(f)


def test_trafic_du_labo_accepte(tmp_path):
    ips, macs = cf.lire_pcap(pcap(tmp_path, "02:42:ac:14:1e:fa", "172.20.30.250"))
    assert all(cf.dans_labo(i) for i in ips) and macs == set()


def test_mac_de_vraie_carte_attrapee(tmp_path):
    # Cas réel trouvé en M9 : la MAC Wi-Fi de la machine dans une fixture.
    _, macs = cf.lire_pcap(pcap(tmp_path, "7c:5c:f8:00:00:01", "172.20.30.250"))
    assert macs == {"7c:5c:f8:00:00:01"}


def test_ip_externe_attrapee(tmp_path):
    ips, _ = cf.lire_pcap(pcap(tmp_path, "02:42:ac:14:1e:fa", "8.8.8.8"))
    assert not cf.dans_labo("8.8.8.8") and "8.8.8.8" in ips
    assert not cf.dans_labo("fe80::1")           # lien local IPv6 : interface réelle


def test_motifs_machine_et_jetons(monkeypatch):
    # Identité FICTIVE : aucun vrai nom de machine n'est écrit dans le dépôt.
    import getpass
    import socket
    monkeypatch.setattr(socket, "gethostname", lambda: "poste-fictif-42")
    monkeypatch.setattr(getpass, "getuser", lambda: "utilisateur_fictif")
    motifs = cf.motifs_machine()
    assert any(m.search("x /home/utilisateur_fictif/y") for m in motifs)
    assert any(m.search("capture de poste-fictif-42") for m in motifs)
    assert not any(m.search("AGRO Rachidi, auteur") for m in motifs)
    assert any(m.search("ghp_" + "A" * 36) for m in cf.MOTIFS_SECRETS)
