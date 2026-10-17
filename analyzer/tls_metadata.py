#!/usr/bin/env python3
"""
MCP-SENTINEL — Analyse de métadonnées TLS (réponse à l'autocritique
« Les règles Sigma ne couvrent pas le trafic MCP chiffré (TLS) »).

En production, la majorité des serveurs MCP exposés publiquement parlent
HTTPS : le corps JSON-RPC est alors chiffré et invisible pour la sonde
réseau. On ne peut donc plus lire `initialize` / `tools/list`. Mais le
handshake TLS, lui, circule EN CLAIR avant le chiffrement : le ClientHello
expose le SNI (nom de domaine visé) et une empreinte JA3 du client.

Ce module lit un PCAP SANS scapy (uniquement struct + hashlib de la
bibliothèque standard) et, pour chaque ClientHello TLS trouvé :
  - extrait le SNI (server_name),
  - calcule l'empreinte JA3 (MD5, méthode Salesforce),
  - émet un événement d'observation au format JSON Lines, compatible avec
    la couche 3 (Wazuh/Sigma via la règle mcp_tls_observe.yml).

Portée assumée : l'analyse TLS fournit une COUVERTURE PARTIELLE
(métadonnées), pas une inspection de contenu. Elle permet de localiser et
d'inventorier un endpoint MCP chiffré (par SNI et port), et de repérer un
client inattendu (JA3 inconnu), mais ne peut pas décider seule de l'absence
d'authentification applicative. C'est exactement l'extension « JA3 / SNI »
annoncée dans les limites du README, ici implémentée.

Usage :
  python3 analyzer/tls_metadata.py capture.pcap \\
      --logfile logs/mcp-tls.log \\
      --sni-indice mcp,model-context,inspector
"""

import os
import sys
import json
import struct
import hashlib
import argparse
from datetime import datetime, timezone


# --- Valeurs GREASE (RFC 8701) à exclure du calcul JA3 ---------------------
GREASE = {0x0a0a, 0x1a1a, 0x2a2a, 0x3a3a, 0x4a4a, 0x5a5a, 0x6a6a, 0x7a7a,
          0x8a8a, 0x9a9a, 0xaaaa, 0xbaba, 0xcaca, 0xdada, 0xeaea, 0xfafa}

# --- Numéros de type de lien pcap (DLT) couramment rencontrés --------------
DLT_NULL = 0        # BSD loopback
DLT_EN10MB = 1      # Ethernet (défaut tcpdump sur lo/eth sous Linux)
DLT_RAW = 101       # IP brut
DLT_LINUX_SLL = 113  # Linux "cooked" capture (any)
DLT_LINUX_SLL2 = 276


# ===========================================================================
# Lecture bas niveau d'un fichier pcap classique (magic 0xa1b2c3d4)
# ===========================================================================

def _lire_pcap(chemin):
    """Générateur de payloads TCP (bytes) depuis un pcap classique.

    Rendement : (ip_src, ip_dst, port_src, port_dst, payload_tcp)
    Ne gère que le format pcap « classique ». Pour pcapng, convertir avec
    `editcap -F pcap in.pcapng out.pcap` (indiqué dans l'erreur).
    """
    with open(chemin, "rb") as f:
        entete = f.read(24)
        if len(entete) < 24:
            raise ValueError("Fichier trop court pour être un pcap")
        magic = entete[:4]
        if magic in (b"\xa1\xb2\xc3\xd4", b"\xd4\xc3\xb2\xa1"):
            boutisme = "<" if magic == b"\xd4\xc3\xb2\xa1" else ">"
        elif magic in (b"\xa1\xb2\x3c\x4d", b"\x4d\x3c\xb2\xa1"):
            boutisme = "<" if magic == b"\x4d\x3c\xb2\xa1" else ">"
        elif magic == b"\x0a\x0d\x0d\x0a":
            raise ValueError(
                "Format pcapng détecté. Convertir d'abord : "
                "editcap -F pcap entree.pcapng sortie.pcap")
        else:
            raise ValueError("Signature pcap inconnue")

        dlt = struct.unpack(boutisme + "I", entete[20:24])[0]

        while True:
            rec = f.read(16)
            if len(rec) < 16:
                break
            _, _, incl_len, _ = struct.unpack(boutisme + "IIII", rec)
            data = f.read(incl_len)
            if len(data) < incl_len:
                break
            resultat = _decoder_trame(data, dlt)
            if resultat:
                yield resultat


def _decoder_trame(data, dlt):
    """Déballe les couches lien/IP/TCP et renvoie le payload TCP."""
    if dlt == DLT_EN10MB:
        if len(data) < 14:
            return None
        ethertype = struct.unpack(">H", data[12:14])[0]
        if ethertype != 0x0800:          # on ne traite que IPv4
            return None
        ip_offset = 14
    elif dlt == DLT_LINUX_SLL:
        if len(data) < 16:
            return None
        if struct.unpack(">H", data[14:16])[0] != 0x0800:
            return None
        ip_offset = 16
    elif dlt == DLT_RAW:
        ip_offset = 0
    elif dlt == DLT_NULL:
        ip_offset = 4
    else:
        return None

    if len(data) < ip_offset + 20:
        return None
    vihl = data[ip_offset]
    if (vihl >> 4) != 4:                 # IPv4 uniquement
        return None
    ihl = (vihl & 0x0F) * 4
    protocole = data[ip_offset + 9]
    if protocole != 6:                   # TCP uniquement
        return None
    ip_src = ".".join(str(b) for b in data[ip_offset + 12:ip_offset + 16])
    ip_dst = ".".join(str(b) for b in data[ip_offset + 16:ip_offset + 20])

    tcp_offset = ip_offset + ihl
    if len(data) < tcp_offset + 20:
        return None
    port_src, port_dst = struct.unpack(">HH", data[tcp_offset:tcp_offset + 4])
    data_offset = (data[tcp_offset + 12] >> 4) * 4
    payload = data[tcp_offset + data_offset:]
    if not payload:
        return None
    return ip_src, ip_dst, port_src, port_dst, payload


# ===========================================================================
# Parsing du ClientHello TLS : SNI + JA3
# ===========================================================================

def _lire_u(buf, pos, n):
    val = int.from_bytes(buf[pos:pos + n], "big")
    return val, pos + n


def parser_client_hello(payload):
    """Retourne {sni, ja3, ja3_hash, version, ciphers, extensions} ou None.

    N'analyse que le premier record TLS Handshake de type ClientHello (22/1).
    """
    try:
        # Record TLS : type(1)=22, version(2), length(2)
        if len(payload) < 5 or payload[0] != 0x16:
            return None
        pos = 5
        # Handshake : type(1)=1 (ClientHello), length(3)
        if payload[pos] != 0x01:
            return None
        pos += 4
        version, pos = _lire_u(payload, pos, 2)   # client_version
        pos += 32                                  # random
        sid_len, pos = _lire_u(payload, pos, 1)    # session id
        pos += sid_len

        # cipher suites
        cs_len, pos = _lire_u(payload, pos, 2)
        ciphers = []
        fin_cs = pos + cs_len
        while pos + 1 < fin_cs:
            c, pos = _lire_u(payload, pos, 2)
            if c not in GREASE:
                ciphers.append(c)

        # compression methods
        comp_len, pos = _lire_u(payload, pos, 1)
        pos += comp_len

        sni = None
        extensions, courbes, formats = [], [], []
        if pos + 2 <= len(payload):
            ext_total, pos = _lire_u(payload, pos, 2)
            fin_ext = pos + ext_total
            while pos + 4 <= fin_ext and pos + 4 <= len(payload):
                ext_type, pos = _lire_u(payload, pos, 2)
                ext_len, pos = _lire_u(payload, pos, 2)
                corps = payload[pos:pos + ext_len]
                pos += ext_len
                if ext_type not in GREASE:
                    extensions.append(ext_type)
                if ext_type == 0x0000:             # server_name (SNI)
                    sni = _extraire_sni(corps)
                elif ext_type == 0x000a:           # supported_groups
                    courbes = _liste_u16(corps[2:])
                elif ext_type == 0x000b:           # ec_point_formats
                    formats = list(corps[1:]) if corps else []

        ja3 = "{},{},{},{},{}".format(
            version,
            "-".join(str(c) for c in ciphers),
            "-".join(str(e) for e in extensions),
            "-".join(str(c) for c in courbes),
            "-".join(str(fmt) for fmt in formats),
        )
        ja3_hash = hashlib.md5(ja3.encode()).hexdigest()
        return {"sni": sni, "ja3": ja3, "ja3_hash": ja3_hash,
                "version": version, "ciphers": ciphers,
                "extensions": extensions}
    except (IndexError, struct.error):
        return None


def _liste_u16(buf):
    out = []
    for i in range(0, len(buf) - 1, 2):
        v = int.from_bytes(buf[i:i + 2], "big")
        if v not in GREASE:
            out.append(v)
    return out


def _extraire_sni(corps):
    """Extrait le premier host_name (type 0) de l'extension server_name."""
    try:
        pos = 2                       # server_name_list length
        while pos + 3 <= len(corps):
            typ = corps[pos]
            ln = int.from_bytes(corps[pos + 1:pos + 3], "big")
            pos += 3
            nom = corps[pos:pos + ln]
            pos += ln
            if typ == 0:
                # Le SNI est une A-label ASCII (RFC 6066) : décodage UTF-8
                # tolérant, suffisant et sans dépendance au codec idna.
                return nom.decode("utf-8", errors="ignore")
    except Exception:
        return None
    return None


# ===========================================================================
# Analyse d'un PCAP : collecte des ClientHello et émission d'événements
# ===========================================================================

def analyser_tls(chemin_pcap, chemin_log=None, indices_sni=None,
                 ja3_connus=None):
    """Parcourt un pcap, extrait les ClientHello, écrit un JSONL par endpoint.

    indices_sni  : liste de sous-chaînes ; si le SNI en contient une, le
                   endpoint est marqué comme « MCP probable ».
    ja3_connus   : ensemble d'empreintes JA3 attendues (agents légitimes) ;
                   un JA3 hors de cette liste lève jа3_inattendu=True.
    """
    indices_sni = [s.lower() for s in (indices_sni or [])]
    ja3_connus = set(ja3_connus or [])

    vus = {}          # (ip_dst, port_dst, ja3_hash, sni) -> événement
    evenements = []

    for ip_src, ip_dst, port_src, port_dst, payload in _lire_pcap(chemin_pcap):
        ch = parser_client_hello(payload)
        if not ch:
            continue
        sni = ch["sni"] or ""
        cle = (ip_dst, port_dst, ch["ja3_hash"], sni)
        if cle in vus:
            continue

        mcp_probable = any(ind in sni.lower() for ind in indices_sni) \
            if indices_sni else None
        ja3_inattendu = (bool(ja3_connus) and
                         ch["ja3_hash"] not in ja3_connus)

        ev = {
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "source": "mcp-sentinel",
            "type": "MCP_TLS_OBSERVE",
            "severite": "INFO",
            "client_ip": ip_src,
            "serveur_ip": ip_dst,
            "serveur_port": port_dst,
            "sni": sni or None,
            "ja3": ch["ja3"],
            "ja3_hash": ch["ja3_hash"],
            "tls_version": ch["version"],
            "mcp_probable_par_sni": mcp_probable,
            "ja3_inattendu": ja3_inattendu,
            "detail": ("Handshake TLS observé en clair : métadonnées "
                       "exploitables bien que le corps MCP soit chiffré"),
        }
        vus[cle] = ev
        evenements.append(ev)
        if chemin_log:
            _ecrire_jsonl(ev, chemin_log)

    return evenements


def _ecrire_jsonl(objet, chemin):
    try:
        with open(chemin, "a", encoding="utf-8") as f:
            f.write(json.dumps(objet, ensure_ascii=False) + "\n")
    except OSError as e:
        print(f"[AVERTISSEMENT] Écriture impossible ({chemin}) : {e}",
              file=sys.stderr)


def main():
    ap = argparse.ArgumentParser(
        description="MCP-SENTINEL — extraction de métadonnées TLS "
                    "(SNI + JA3) pour couverture du trafic MCP chiffré")
    ap.add_argument("pcap", help="Fichier PCAP (format classique)")
    ap.add_argument("--logfile", "-l", default=None,
                    help="Fichier JSON Lines des observations TLS (Wazuh)")
    ap.add_argument("--sni-indice", default="mcp,model-context,inspector",
                    help="Sous-chaînes SNI marquant un endpoint MCP probable "
                         "(séparées par des virgules)")
    ap.add_argument("--ja3-connus", default=None,
                    help="Fichier texte d'empreintes JA3 légitimes "
                         "(une par ligne) pour repérer un client inattendu")
    args = ap.parse_args()

    ja3_connus = None
    if args.ja3_connus and os.path.exists(args.ja3_connus):
        with open(args.ja3_connus, encoding="utf-8") as f:
            ja3_connus = {l.strip() for l in f if l.strip()
                          and not l.startswith("#")}

    indices = [s.strip() for s in args.sni_indice.split(",") if s.strip()]
    evenements = analyser_tls(args.pcap, chemin_log=args.logfile,
                              indices_sni=indices, ja3_connus=ja3_connus)

    print(json.dumps({
        "fichier_pcap": args.pcap,
        "client_hello_uniques": len(evenements),
        "endpoints_mcp_probables": sum(
            1 for e in evenements if e["mcp_probable_par_sni"]),
        "clients_ja3_inattendus": sum(
            1 for e in evenements if e["ja3_inattendu"]),
        "observations": evenements,
    }, indent=2, ensure_ascii=False))

    if args.logfile:
        print(f"[MCP-SENTINEL] {len(evenements)} observation(s) TLS "
              f"écrite(s) dans : {args.logfile}", file=sys.stderr)


if __name__ == "__main__":
    main()
