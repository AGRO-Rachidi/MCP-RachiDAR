#!/usr/bin/env python3
"""
MCP-SENTINEL : banc de mesure des ressources (M4.3).

Pourquoi : l'outil vise des SOC à ressources limitées. Il faut donc chiffrer
ce qu'il consomme (débit en paquets par seconde, mémoire maximale, temps
total), pour la sonde PCAP et pour Zeek avec le paquet, sur des captures de
tailles croissantes, sur un matériel décrit précisément.

Captures de mesure : faute de gros volumes de trafic MCP réel, on AMPLIFIE
les trois captures réelles du corpus v1 : chaque copie décale les
horodatages et réécrit l'adresse IP du client (10.a.b.<octet d'origine>),
pour que chaque copie forme des connexions distinctes. Le contenu MCP
(en-têtes, corps) reste octet pour octet celui des captures réelles. Ces
fichiers servent à MESURER DES RESSOURCES, jamais à évaluer la détection.
Les sommes de contrôle IP ne sont pas recalculées : les deux sondes les
ignorent (Zeek avec -C).

Mesures :
  - sonde PCAP : /usr/bin/time -v (temps écoulé, mémoire résidente max) ;
  - sonde PCAP, ancienne lecture (rdpcap, tout en mémoire) : pour comparer ;
  - Zeek 9.0.0 + zeek-mcp-sentinel : temps mesuré DANS le conteneur, mémoire
    maximale du cgroup du conteneur (memory.peak, qui inclut le cache de
    pages du fichier lu : majorant).

Usage :
  python3 scripts/mesurer_ressources.py [--facteurs 10 100 1000] [--sans-zeek]
Sorties : mesures/ (ignoré par Git) et tableau Markdown sur la sortie standard.
"""

import argparse
import os
import platform
import re
import struct
import subprocess
import sys
import time

RACINE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
CORPUS = os.path.join(RACINE, "datasets", "mcp-sentinel-corpus-v1", "captures")
SORTIE = os.path.join(RACINE, "mesures")
PYTHON = os.environ.get("PYTHON", sys.executable)
PORTS_SERVEURS = {6300, 6301, 6400, 6401, 8080, 9000}


def lire(chemin):
    with open(chemin, "rb") as f:
        d = f.read()
    assert d[:4] == b"\xd4\xc3\xb2\xa1", "PCAP petit-boutiste microseconde attendu"
    entete, pos, paquets = d[:24], 24, []
    while pos + 16 <= len(d):
        s, u, n, o = struct.unpack("<IIII", d[pos:pos + 16])
        paquets.append((s + u / 1e6, d[pos + 16:pos + 16 + n], o))
        pos += 16 + n
    return entete, paquets


def amplifier(facteur, chemin_sortie):
    """Écrit `facteur` copies des captures du corpus, l'une après l'autre."""
    sources = [lire(os.path.join(CORPUS, n)) for n in sorted(os.listdir(CORPUS))]
    entete = sources[0][0]
    nb = 0
    with open(chemin_sortie, "wb") as f:
        f.write(entete)
        t0 = 1_800_000_000.0
        for copie in range(facteur):
            a, b = (copie // 256) % 256, copie % 256
            for _e, paquets in sources:
                debut = paquets[0][0]
                fin = paquets[-1][0]
                for ts, octets, orig in paquets:
                    p = bytearray(octets)
                    # Ethernet (14 octets), puis IPv4 : IP source en 26, destination en 30.
                    if len(p) > 38 and p[12:14] == b"\x08\x00":
                        ihl = (p[14] & 0x0F) * 4
                        sport, dport = struct.unpack("!HH", p[14 + ihl:14 + ihl + 4])
                        # Le client est le côté dont le port n'est pas un port serveur.
                        if sport not in PORTS_SERVEURS:
                            p[26:29] = bytes([10, a, b])
                        if dport not in PORTS_SERVEURS:
                            p[30:33] = bytes([10, a, b])
                    t = t0 + (ts - debut)
                    f.write(struct.pack("<IIII", int(t), int((t % 1) * 1e6), len(p), orig))
                    f.write(p)
                    nb += 1
                t0 += (fin - debut) + 1.0
    return nb


def mesurer_pcap(chemin, ancienne_lecture=False):
    if ancienne_lecture:
        cmd = [PYTHON, "-c", "import sys; from scapy.all import rdpcap; "
               "print(len(rdpcap(sys.argv[1])))", chemin]
    else:
        cmd = [PYTHON, os.path.join(RACINE, "analyzer", "mcp_fingerprint.py"),
               chemin, "--output", os.devnull, "--logfile", os.devnull]
    r = subprocess.run(["/usr/bin/time", "-v"] + cmd, capture_output=True, text=True)
    err = r.stderr
    ecoule = re.search(r"Elapsed \(wall clock\) time.*: (?:(\d+):)?(\d+):([\d.]+)", err)
    h = int(ecoule.group(1) or 0)
    secondes = h * 3600 + int(ecoule.group(2)) * 60 + float(ecoule.group(3))
    rss_ko = int(re.search(r"Maximum resident set size \(kbytes\): (\d+)", err).group(1))
    return secondes, rss_ko / 1024


def mesurer_zeek(chemin):
    rel = os.path.relpath(chemin, RACINE)
    script = ("d=$(date +%s.%N); zeek -C -r /data/" + rel +
              " /data/zeek-mcp-sentinel/scripts LogAscii::use_json=T >/dev/null 2>&1; "
              "f=$(date +%s.%N); echo TEMPS $d $f; echo PIC $(cat /sys/fs/cgroup/memory.peak)")
    r = subprocess.run(["docker", "run", "--rm", "--user", f"{os.getuid()}:{os.getgid()}",
                        "-v", f"{RACINE}:/data:ro", "--tmpfs", "/out:mode=1777", "-w", "/out",
                        "--entrypoint", "sh", "zeek/zeek:9.0.0", "-c", script],
                       capture_output=True, text=True)
    t = re.search(r"TEMPS ([\d.]+) ([\d.]+)", r.stdout)
    pic = re.search(r"PIC (\d+)", r.stdout)
    return float(t.group(2)) - float(t.group(1)), int(pic.group(1)) / 1024 / 1024


def median(v):
    v = sorted(v)
    n = len(v)
    return v[n // 2] if n % 2 else (v[n // 2 - 1] + v[n // 2]) / 2


def etendue(v, decimales):
    return f"[{min(v):.{decimales}f}-{max(v):.{decimales}f}]"


def materiel():
    cpu = "inconnu"
    for ligne in open("/proc/cpuinfo"):
        if ligne.startswith("model name"):
            cpu = ligne.split(":", 1)[1].strip()
            break
    mem = int(open("/proc/meminfo").readline().split()[1]) / 1024 / 1024
    return (f"{cpu}, {os.cpu_count()} fils, {mem:.1f} Go de RAM, "
            f"Linux {platform.release()}, Python {platform.python_version()}")


def main():
    ap = argparse.ArgumentParser(description="Banc de mesure des ressources")
    ap.add_argument("--facteurs", type=int, nargs="+", default=[10, 100, 1000])
    ap.add_argument("--sans-zeek", action="store_true")
    ap.add_argument("--repetitions", type=int, default=3,
                    help="mesures par taille ; on publie médiane [min-max]")
    args = ap.parse_args()
    os.makedirs(SORTIE, exist_ok=True)
    print(f"Matériel : {materiel()}")
    print(f"Date : {time.strftime('%Y-%m-%d %H:%M')} ; {args.repetitions} répétitions, "
          "médiane [min-max]\n")
    print("| Facteur | Paquets | Taille (Mo) | Sonde PCAP : temps (s) | paquets/s | Mb/s | "
          "mémoire max (Mo) | Ancienne lecture rdpcap : mémoire (Mo) | "
          "Zeek : temps (s) | paquets/s | Mb/s | mémoire max (Mo) |")
    print("|---|---|---|---|---|---|---|---|---|---|---|---|")
    for k in args.facteurs:
        chemin = os.path.join(SORTIE, f"amplifie-x{k}.pcap")
        nb = amplifier(k, chemin)
        octets = os.path.getsize(chemin)
        taille = octets / 1024 / 1024
        # Débit en mégabits par seconde (décimal) : octets x 8 / temps / 1e6.
        mbps = lambda t: octets * 8 / t / 1e6
        # Plusieurs répétitions : une mesure isolée de temps ou de mémoire
        # varie trop (cache disque, autres processus) pour être publiée seule.
        rp = [mesurer_pcap(chemin) for _ in range(args.repetitions)]
        t_p, m_p = median([x[0] for x in rp]), median([x[1] for x in rp])
        # L'ancienne lecture charge tout en mémoire : au-delà de 100 000
        # paquets, elle risquerait de saturer une machine de 7,2 Go (arrêt
        # prévu par la mission). Non mesurée au-delà, pour cette raison.
        m_old = (f"{mesurer_pcap(chemin, ancienne_lecture=True)[1]:.0f}"
                 if nb <= 100_000 else "non mesurée (risque de saturation)")
        if args.sans_zeek:
            z = "n/a | n/a | n/a | n/a"
        else:
            rz = [mesurer_zeek(chemin) for _ in range(args.repetitions)]
            t_z, m_z = median([x[0] for x in rz]), median([x[1] for x in rz])
            z = (f"{t_z:.1f} {etendue([x[0] for x in rz], 1)} | {nb / t_z:,.0f} | "
                 f"{mbps(t_z):.1f} | {m_z:.0f} {etendue([x[1] for x in rz], 0)}")
        print(f"| x{k} | {nb:,} | {taille:.1f} | "
              f"{t_p:.1f} {etendue([x[0] for x in rp], 1)} | {nb / t_p:,.0f} | {mbps(t_p):.1f} | "
              f"{m_p:.0f} {etendue([x[1] for x in rp], 0)} | {m_old} | {z} |", flush=True)


if __name__ == "__main__":
    main()
