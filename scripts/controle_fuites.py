#!/usr/bin/env python3
"""
MCP-RachiDAR : contrôle automatique des FUITES dans les fichiers publiés (M9).

POURQUOI. En M9.2, une capture du laboratoire contenait des annonces mDNS de la
machine hôte (nom de la machine, service annoncé), relayées par le pont Docker.
Elle n'a pas été publiée, mais rien ne l'aurait empêché. Ce contrôle, lancé par
la CI à chaque poussée, ÉCHOUE si un fichier VERSIONNÉ contient :
  1. dans un PCAP : une adresse IP hors des plages du laboratoire, ou une adresse
     MAC « universelle » (celle d'une vraie carte réseau ; Docker attribue des
     adresses « administrées localement ») ;
  2. dans un journal ou une preuve en texte (corpus, preuves des missions) : une
     adresse IP hors des plages du laboratoire, sauf exception JUSTIFIÉE ci-dessous ;
  3. dans n'importe quel fichier versionné : le nom de la machine de développement,
     un chemin de son dossier personnel, ou un jeton réel (GitHub, AWS, clé privée,
     en-tête Bearer long).
Bibliothèque standard seulement (lecteur PCAP minimal intégré).
Usage : python scripts/controle_fuites.py   (code de sortie 1 si fuite)
"""

import ipaddress
import os
import re
import struct
import subprocess
import sys

RACINE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

# Plages du laboratoire et adresses techniques sans information.
PLAGES_LABO = [ipaddress.ip_network(p) for p in (
    "172.20.0.0/16",        # mcp-sentinel-net
    "172.31.96.0/24",       # réseau interne du banc M9.6
    "127.0.0.0/8", "0.0.0.0/32", "255.255.255.255/32",
    "192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24",   # documentation (RFC 5737)
    "::1/128", "::/128",
)]

# Exceptions JUSTIFIÉES (fichier -> raison). Données dérivées de captures
# tierces PUBLIQUES (CTU, Université technique de Prague), publiées comme telles.
EXCEPTIONS_TEXTE = {
    "docs/registre_m9_2/faux_positifs_ctu32.jsonl":
        "alerte tirée de la capture publique CTU-Normal-32 (trafic tiers anonymisé)",
    "docs/registre_m9_2/domaines_mixtes_scoreB_ctu32.jsonl":
        "même alerte, score B (capture publique CTU-Normal-32)",
}

def motifs_machine():
    """Identité de la machine qui EXÉCUTE le contrôle (nom d'hôte, dossier
    personnel), lue au moment de l'exécution : aucun nom n'est écrit dans ce
    fichier (une première version les contenait en clair et se signalait
    elle-même). Sur le poste de développement, on cherche ses noms ; dans la
    CI, ceux du serveur d'intégration, qui ne doivent pas apparaître non plus."""
    import getpass
    import socket
    motifs = []
    hote = socket.gethostname()
    if len(hote) >= 6 and hote.lower() not in ("localhost", "runner"):
        motifs.append(re.compile(re.escape(hote), re.I))
    try:
        utilisateur = getpass.getuser()
    except Exception:
        utilisateur = ""
    if utilisateur:
        motifs.append(re.compile(re.escape(f"/home/{utilisateur}/")))
    return motifs


MOTIFS_MACHINE = motifs_machine()
# Jetons réels probables. Les faux secrets de test (« NEPASCOPIER ») sont exclus.
MOTIFS_SECRETS = [re.compile(p) for p in (
    r"ghp_[A-Za-z0-9]{30,}", r"github_pat_[A-Za-z0-9_]{30,}", r"AKIA[0-9A-Z]{16}",
    r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----",
    r"Bearer [A-Za-z0-9._\-]{30,}", r"sk-[A-Za-z0-9]{32,}",
)]
EXT_TEXTE_PREUVES = (".log", ".jsonl", ".json", ".csv", ".txt")
DOSSIERS_PREUVES = ("datasets/", "docs/")
IPV4 = re.compile(r"(?<![\d.])(\d{1,3}(?:\.\d{1,3}){3})(?![\d.])")


def dans_labo(adresse):
    try:
        a = ipaddress.ip_address(adresse)
    except ValueError:
        return True                      # pas une adresse (numéro de version...)
    if a.version == 6 and a.is_link_local:
        return False                     # fe80::/10 : trahit une interface réelle
    return any(a in p for p in PLAGES_LABO if p.version == a.version)


def mac_universelle(octets):
    """Vraie carte réseau : bit « administrée localement » à 0, et unicast."""
    return not (octets[0] & 0x02) and not (octets[0] & 0x01) and any(octets)


def lire_pcap(chemin):
    """(adresses IP, adresses MAC universelles) d'un PCAP classique."""
    ips, macs = set(), set()
    with open(chemin, "rb") as f:
        tete = f.read(24)
        if len(tete) < 24:
            return ips, macs
        magie = tete[:4]
        if magie in (b"\xd4\xc3\xb2\xa1", b"\x4d\x3c\xb2\xa1"):
            e = "<"
        elif magie in (b"\xa1\xb2\xc3\xd4", b"\xa1\xb2\x3c\x4d"):
            e = ">"
        else:
            raise ValueError("format non pris en charge (pcapng ?)")
        lien = struct.unpack(e + "I", tete[20:24])[0]
        while True:
            entete = f.read(16)
            if len(entete) < 16:
                break
            longueur = struct.unpack(e + "I", entete[8:12])[0]
            trame = f.read(longueur)
            if lien == 1 and len(trame) >= 14:              # Ethernet
                for mac in (trame[0:6], trame[6:12]):
                    if mac_universelle(mac):
                        macs.add(":".join(f"{b:02x}" for b in mac))
                type_, ip = struct.unpack(">H", trame[12:14])[0], trame[14:]
            elif lien == 113 and len(trame) >= 16:          # Linux SLL
                type_, ip = struct.unpack(">H", trame[14:16])[0], trame[16:]
            elif lien == 276 and len(trame) >= 20:          # Linux SLL2
                type_, ip = struct.unpack(">H", trame[0:2])[0], trame[20:]
            elif lien in (101, 228):                        # IPv4 brut
                type_, ip = 0x0800, trame
            else:
                continue
            if type_ == 0x0800 and len(ip) >= 20:
                ips.add(str(ipaddress.ip_address(ip[12:16])))
                ips.add(str(ipaddress.ip_address(ip[16:20])))
            elif type_ == 0x86DD and len(ip) >= 40:
                ips.add(str(ipaddress.ip_address(ip[8:24])))
                ips.add(str(ipaddress.ip_address(ip[24:40])))
    return ips, macs


def fichiers_versionnes():
    r = subprocess.run(["git", "ls-files"], cwd=RACINE, capture_output=True, text=True)
    return [l for l in r.stdout.splitlines() if l]


def controler():
    fuites = []
    for rel in fichiers_versionnes():
        chemin = os.path.join(RACINE, rel)
        if not os.path.isfile(chemin):
            continue
        if rel.endswith((".pcap", ".pcapng")):
            try:
                ips, macs = lire_pcap(chemin)
            except ValueError as exc:
                fuites.append((rel, f"PCAP illisible par le contrôle : {exc}"))
                continue
            hors = sorted(i for i in ips if not dans_labo(i))
            if hors:
                fuites.append((rel, f"adresses IP hors labo : {', '.join(hors[:8])}"))
            if macs:
                fuites.append((rel, f"adresses MAC universelles : {', '.join(sorted(macs)[:5])}"))
            continue
        try:
            texte = open(chemin, encoding="utf-8").read()
        except (UnicodeDecodeError, OSError):
            continue                     # binaire (gzip, image) : non textuel
        for m in MOTIFS_MACHINE:
            if m.search(texte):
                fuites.append((rel, f"trace de la machine de développement ({m.pattern})"))
        for m in MOTIFS_SECRETS:
            for t in m.findall(texte):
                if "NEPASCOPIER" not in t:
                    fuites.append((rel, f"jeton probable ({t[:12]}...)"))
        if rel.startswith(DOSSIERS_PREUVES) and rel.endswith(EXT_TEXTE_PREUVES) \
                and rel not in EXCEPTIONS_TEXTE:
            hors = sorted({i for i in IPV4.findall(texte) if not dans_labo(i)})
            if hors:
                fuites.append((rel, f"adresses IP hors labo : {', '.join(hors[:8])}"))
    return fuites


def main():
    fuites = controler()
    for rel, motif in fuites:
        print(f"FUITE  {rel} : {motif}")
    print(f"{len(fuites)} fuite(s) ; {len(EXCEPTIONS_TEXTE)} exception(s) justifiée(s)",
          file=sys.stderr)
    return 1 if fuites else 0


if __name__ == "__main__":
    sys.exit(main())
