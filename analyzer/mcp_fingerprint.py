#!/usr/bin/env python3
"""
MCP-RachiDAR, Analyseur d'empreinte protocolaire MCP (version officielle).

Lit un fichier PCAP, identifie les serveurs MCP et détecte les classes de
vulnérabilité documentées dans docs/REFERENCES.md :
  - CVE-2025-49596 : requête MCP acceptée sans en-tête d'authentification
  - CVE-2025-66414 : en-tête Host incohérent avec l'IP de destination
  - CVE-2026-49257 : inventaire d'outils MCP exposé sans authentification

Produit deux flux JSON Lines séparés (contrat d'interface entre couches) :
  --logfile   : alertes de sécurité (couche 3, Wazuh/Sigma)
  --graphlog  : événements agents/outils (couche 4, Neo4j)

Les constantes et fonctions de parsing/détection sont importées de
analyzer/mcp_common.py (source unique, partagée avec le parser Zeek et les
tests). Seule la lecture réseau (scapy) vit ici, en import paresseux.

Usage :
  python3 analyzer/mcp_fingerprint.py <fichier.pcap> \\
      --logfile logs/mcp-rachidar.log \\
      --graphlog logs/mcp-graph.log

Auteur : AGRO-Rachidi (MCP-RachiDAR)
"""

import hashlib
import os
import sys
import json
import argparse
import bisect
import itertools
from datetime import datetime, timezone
from collections import defaultdict

# Briques partagées (aucune dépendance scapy).
from mcp_common import (
    normaliser_rpc,
    MCP_METHODS, AUTH_HEADERS, est_requete_mcp,
    ecrire_jsonl, extraire_payload,
    parser_requete_http, parser_reponse_http, extraire_json_rpc,
    sortie_udp_a_signaler, extraire_tous_json_rpc, charset_suspect, alerte_evasion,
    verifier_auth_absente, verifier_incoherence_host,
    evaluer_requete, identifiant_agent,
    detecter_version_protocole, verifier_desync,
    resultat_reponse, severite_selon_resultat, resultat_serveur,
    evenement_ecartes, evenement_serveur_observe, versions_flux, decouper_messages_http,
    alertes_frequence, FREQUENCE_FENETRE_DEFAUT, FREQUENCE_SEUIL_DEFAUT,
    alertes_connectivite_sortante, alertes_hotes_multiples,
    extraire_sni, alertes_sni_rebinding,
)
from politique import (
    Politique, alertes_politique_requete, alertes_serveurs_non_declares,
)


# Une connexion sans paquet depuis ce délai (temps de la CAPTURE) est
# analysée et libérée même sans FIN/RST : borne la mémoire sur une longue
# capture où des connexions restent à moitié fermées.
DELAI_INACTIVITE_S = 120
VERIFIER_INACTIVITE_TOUS_LES = 5000   # paquets


FRAGMENTS_MAX = 512           # paquets fragmentés en attente (borne la mémoire)
MORCEAUX_MAX = 8192           # morceaux par paquet (65 535 octets / 8 : le maximum d'IP)
# Pentest L14 : octets gardés par sens d'une connexion avant une analyse intermédiaire. Une
# seule connexion de 1 Go jamais fermée aurait rempli la mémoire de la machine.
OCTETS_MAX_PAR_SENS = 16 * 1024 * 1024
CONNEXIONS_MAX = 50000        # au-delà, la plus ancienne est analysée et libérée
DELAI_APRES_RST_S = 5         # on garde la connexion un instant après un RST (L3)
INDICES_MCP_BRUTS = (b'"jsonrpc"', b" /mcp", b"Mcp-Method", b"MCP-Protocol-Version")
MEMBRES_LOT_MAX = 100         # appels DIFFÉRENTS détaillés par lot JSON-RPC (L5)


def _segment_tcp(paquet, fragments, perdus=None):
    """(ip_src, ip_dst, segment TCP, charge utile) ou None.

    Audit du 2026-12-10, constat 8 : IPv6 et paquets IPv4 fragmentés étaient ignorés, donc
    invisibles. Et la charge utile est bornée par la longueur annoncée par IP : les trames
    courtes sont complétées par des octets nuls (bourrage Ethernet, 60 octets au moins) que
    scapy rend comme une charge, ce qui polluait le flux réassemblé.
    """
    from scapy.all import IP, IPv6, TCP
    from scapy.layers.inet6 import IPv6ExtHdrFragment
    frag6 = paquet.getlayer(IPv6ExtHdrFragment) if paquet.haslayer(IPv6) else None
    if frag6 is not None and not (frag6.offset or frag6.m):
        frag6 = None                                       # « fragment » unique et complet
    if frag6 is None and paquet.haslayer(TCP):
        tcp = paquet[TCP]
        # Couche IP qui PORTE ce segment (la plus proche, en cas de tunnel).
        ip = tcp.underlayer
        while ip is not None and not isinstance(ip, (IP, IPv6)):
            ip = ip.underlayer
        if ip is None:
            return None
        if not (isinstance(ip, IP) and (ip.frag or ip.flags.MF)):
            charge = bytes(tcp.payload)
            entete = (tcp.dataofs or 5) * 4
            if isinstance(ip, IP):
                # len vaut 0 ou None quand la carte segmente elle-même (TSO) : non bornée.
                annonce = ip.len - (ip.ihl or 5) * 4 - entete if ip.len else None
            else:
                autour = len(ip.payload) - len(tcp)        # extensions IPv6 éventuelles
                annonce = ip.plen - max(autour, 0) - entete if ip.plen else None
            if annonce is not None:
                charge = charge[:max(annonce, 0)]
            return ip.src, ip.dst, tcp, charge
    if frag6 is not None:
        # Pentest L10 : IPv6 fragmenté était ignoré sans un mot.
        ip = paquet[IPv6]
        if frag6.nh != 6:
            return None
        cle, decalage, suite = (ip.src, ip.dst, 6, "v6", frag6.id), frag6.offset * 8, frag6.m
        octets = bytes(frag6.payload)
        if ip.plen:
            octets = octets[:max(ip.plen - (len(ip.payload) - len(frag6.payload)), 0)]
    else:
        if not paquet.haslayer(IP):
            return None
        ip = paquet[IP]
        if ip.proto != 6 or not (ip.frag or ip.flags.MF):
            return None
        cle, decalage, suite = (ip.src, ip.dst, ip.proto, ip.id), ip.frag * 8, ip.flags.MF
        octets = bytes(ip.payload)
        if ip.len:
            octets = octets[:max(ip.len - (ip.ihl or 5) * 4, 0)]
    if cle not in fragments and len(fragments) >= FRAGMENTS_MAX:
        ancien = next(iter(fragments))                     # le plus ancien
        fragments.pop(ancien)
        if perdus is not None:                             # L10 : perdu, mais jamais en silence
            perdus[ancien[:2]] = perdus.get(ancien[:2], 0) + 1
    f = fragments.setdefault(cle, {"morceaux": {}, "total": None, "recus": 0,
                                   "ts": float(paquet.time)})
    if len(f["morceaux"]) < MORCEAUX_MAX and decalage not in f["morceaux"]:
        f["morceaux"][decalage] = octets
        f["recus"] += len(octets)
    if not suite:
        f["total"] = decalage + len(octets)
    if f["total"] is None or f["recus"] < f["total"]:      # inutile d'essayer trop tôt
        return None
    assemble = bytearray()
    for debut in sorted(f["morceaux"]):
        if debut > len(assemble):
            return None                                    # il manque un morceau
        assemble.extend(f["morceaux"][debut][len(assemble) - debut:])
    if len(assemble) < f["total"]:
        return None
    del fragments[cle]
    tcp = TCP(bytes(assemble[:f["total"]]))
    return ip.src, ip.dst, tcp, bytes(tcp.payload)


def messages_http_en_flux(chemin_fichier, statistiques=None, flux_tcp=None):
    """Lit un PCAP EN FLUX et produit les messages HTTP complets.

    Pourquoi (M4.3) : rdpcap chargeait tout le fichier en mémoire, puis on
    gardait tous les segments jusqu'à la fin ; la mémoire croissait avec la
    taille de la capture, inacceptable pour un SOC à ressources limitées.
    Ici, chaque connexion TCP est réassemblée, analysée et LIBÉRÉE dès qu'elle
    se ferme (RST, ou FIN dans les deux sens) ou devient inactive. La mémoire
    dépend du nombre de connexions ouvertes en même temps.

    flux_tcp : dict optionnel rempli {(ip_init, ip_dst, port_dst): nb_connexions}.
    L'initiateur est le côté qui envoie le SYN initial (SYN sans ACK). Sert à
    repérer les connexions SORTANTES d'un serveur MCP (M4.9).

    Produit des tuples (ts, ip_src, port_src, ip_dst, port_dst, message),
    dans l'ordre chronologique À L'INTÉRIEUR d'une connexion ; d'une
    connexion à l'autre, dans l'ordre de fermeture (approximation sans effet
    sur les règles par flux ; voir docs/PERFORMANCES.md).
    """
    from scapy.all import PcapReader, TCP, UDP

    udp_vus = {}      # échange UDP -> (initiateur, destination, port)
    perdus = {}       # (src, dst) -> paquets fragmentés abandonnés
    fragments = {}    # (src, dst, protocole, id) -> morceaux d'un paquet IP fragmenté
    connexions = {}   # cle -> {"sens": {sens: [segments]}, "fin": set(), "dernier": ts}

    def cle_de(a, pa, b, pb):
        return (a, pa, b, pb) if (a, pa) <= (b, pb) else (b, pb, a, pa)

    def anomalie(motif, ts, sens, mcp=False):
        """Échange que la sonde n'a pas pu lire avec certitude : compté et signalé."""
        if statistiques is not None:
            statistiques.setdefault("evasions", []).append((motif, ts) + tuple(sens) + (mcp,))

    def vider(cle):
        c = connexions.pop(cle)
        sortie = []
        # L2, L4 : des segments contradictoires donnent PLUSIEURS lectures. La première compte
        # comme d'habitude ; des autres, on ne garde que les messages différents, au même
        # rang, marqués « variante ».
        lectures = {s: versions_flux(segs) for s, segs in c["sens"].items()}
        for s, versions in lectures.items():
            if len(versions) > 1:
                # Signalé d'office si les octets bruts parlent de MCP, même illisibles.
                mcp = any(i in o for _q, _t, o in c["sens"][s] for i in INDICES_MCP_BRUTS)
                anomalie("segments_contradictoires", c["sens"][s][0][1], s, mcp)
        flux_sens = {s: v[0] for s, v in lectures.items()}
        messages = {s: decouper_messages_http(f) for s, (f, _r) in flux_sens.items()}
        # Audit, constat 13 : des paquets d'un seul côté, sans SYN-ACK ni donnée en retour,
        # peuvent être forgés à l'aveugle. Signalé ici, sévérité plafonnée plus loin.
        confirmee = c["syn_ack"] or len(c["sens"]) >= 2
        if c["syn"] is None and statistiques is not None:
            # L9 : connexion ouverte AVANT la capture. Sans SYN, l'initiateur se devine : il
            # parle depuis un port éphémère (32768 et plus, défaut de Linux) vers un port bas.
            for ip_s, port_s, ip_d, port_d in c["sens"]:
                # Même adresse des deux côtés : la machine se parle à elle-même, rien ne sort
                # (et le client local serait pris pour le serveur qui « sort »).
                if port_s >= 32768 > port_d and ip_s != ip_d:
                    statistiques.setdefault("sorties_devinees", set()).add((ip_s, ip_d, port_d))
        if confirmee and c["initiateur"] and statistiques is not None:
            statistiques.setdefault("sorties_confirmees", set()).add(c["initiateur"])
        for (ip_s, port_s, ip_d, port_d), (flux, reperes) in flux_sens.items():
            msgs = messages[(ip_s, port_s, ip_d, port_d)]
            # Réponses à HEAD : sans corps, malgré leur Content-Length (constat 4).
            methodes = [m["premiere_ligne"].split(" ")[0]
                        for m in messages.get((ip_d, port_d, ip_s, port_s), [])
                        if not m["premiere_ligne"].startswith("HTTP/")]
            if "HEAD" in methodes:
                msgs = decouper_messages_http(flux, methodes)
            positions = [p for p, _t in reperes]
            for m in msgs:
                m["connexion_confirmee"] = confirmee
                # Date : arrivée du segment portant le premier octet du message.
                i = bisect.bisect_right(positions, m["position"]) - 1
                ts_m = reperes[max(i, 0)][1]
                sortie.append((ts_m, ip_s, port_s, ip_d, port_d, m))
            contenu = lambda m: (m["premiere_ligne"], tuple(m["en_tetes"].items()), m["corps"])
            autres = lectures[(ip_s, port_s, ip_d, port_d)][1:]
            vus = {contenu(m) for m in msgs} if autres else set()
            for flux2, reperes2 in autres:
                positions2 = [p for p, _t in reperes2]
                for rang, m in enumerate(decouper_messages_http(flux2, methodes)):
                    if contenu(m) in vus:
                        continue
                    vus.add(contenu(m))
                    m.update(connexion_confirmee=confirmee, variante=rang)
                    i = bisect.bisect_right(positions2, m["position"]) - 1
                    sortie.append((reperes2[max(i, 0)][1], ip_s, port_s, ip_d, port_d, m))
        sortie.sort(key=lambda x: x[0])
        return sortie

    nb = 0
    with PcapReader(chemin_fichier) as lecteur:
        for paquet in lecteur:
            nb += 1
            ts = float(paquet.time)
            lu = _segment_tcp(paquet, fragments, perdus)
            if lu is None and flux_tcp is not None and paquet.haslayer(UDP):
                # L9 : qui a parlé le premier ? L'initiateur est la source du premier paquet.
                u = paquet[UDP]
                ip = u.underlayer
                if getattr(ip, "src", None) and len(udp_vus) < CONNEXIONS_MAX:
                    k = cle_de(ip.src, u.sport, ip.dst, u.dport)
                    if k not in udp_vus:
                        udp_vus[k] = (ip.src, ip.dst, u.dport)
                        if statistiques is not None and sortie_udp_a_signaler(ip.dst, u.dport):
                            statistiques.setdefault("sorties_udp", set()).add(udp_vus[k])
                    elif udp_vus[k][0] == ip.dst and statistiques is not None:
                        statistiques.setdefault("sorties_confirmees", set()).add(udp_vus[k])
            if lu is None:
                continue
            ip_s, ip_d, tcp, charge = lu
            cle = cle_de(ip_s, tcp.sport, ip_d, tcp.dport)
            drapeaux = int(tcp.flags)
            ouvre = (drapeaux & 0x02) and not (drapeaux & 0x10)      # SYN sans ACK
            if ouvre and cle in connexions and connexions[cle]["rst"]:
                yield from vider(cle)             # même couple de ports, nouvelle connexion
            if cle not in connexions and len(connexions) >= CONNEXIONS_MAX:
                if statistiques is not None:
                    statistiques["connexions_evincees"] = \
                        statistiques.get("connexions_evincees", 0) + 1
                yield from vider(next(iter(connexions)))
            c = connexions.setdefault(cle, {"sens": defaultdict(list),
                                            "fin": set(), "dernier": ts,
                                            "syn_ack": False, "rst": {}, "syn": None,
                                            "initiateur": None, "octets": defaultdict(int),
                                            "sni": set()})
            c["dernier"] = ts
            sens = (ip_s, tcp.sport, ip_d, tcp.dport)
            if charge:
                # L3 : le même poste envoie des données APRÈS avoir coupé. Une vraie coupure
                # est définitive ; un RST au mauvais numéro est ignoré par le destinataire
                # (RFC 5961, 3.2). On ne croit donc plus un RST sur parole.
                if (ip_s, tcp.sport) in c["rst"] and not c["rst"][(ip_s, tcp.sport)]:
                    c["rst"][(ip_s, tcp.sport)] = True
                    anomalie("donnees_apres_rst", ts, sens)
                c["sens"][sens].append((tcp.seq, ts, charge))
                c["octets"][sens] += len(charge)
                # 9B.6 : nom TLS (SNI) relevé au passage, sans seconde lecture :
                # le ClientHello tient dans le premier segment du client.
                if statistiques is not None and charge[:1] == b"\x16":
                    sni = extraire_sni(charge)
                    # L16 : une observation par connexion et par nom, pas par paquet.
                    if sni and (sens, sni) not in c["sni"]:
                        if len(c["sni"]) < 20:
                            c["sni"].add((sens, sni))
                        statistiques.setdefault("sni", []).append(
                            (ts, ip_s, tcp.sport, ip_d, tcp.dport, sni))
            if drapeaux & 0x12 == 0x12:
                # L7 : un SYN-ACK ne confirme que s'il répond au SYN vu (accusé = numéro
                # initial + 1). Sans SYN dans la capture, on ne peut pas vérifier : admis.
                if c["syn"] is None or c["syn"] == (ip_d, tcp.dport, tcp.ack):
                    c["syn_ack"] = True
            if ouvre:
                # SYN sans ACK : ce paquet ouvre la connexion, src = initiateur.
                k = (ip_s, ip_d, tcp.dport)
                c["syn"] = (ip_s, tcp.sport, (tcp.seq + 1) % (1 << 32))
                c["initiateur"] = k
                if flux_tcp is not None:
                    flux_tcp[k] = flux_tcp.get(k, 0) + 1
            if drapeaux & 0x01:                      # FIN
                c["fin"].add((ip_s, tcp.sport))
            if drapeaux & 0x04:                      # RST : fermeture ANNONCÉE, voir L3
                c["rst"].setdefault((ip_s, tcp.sport), False)
            if len(c["fin"]) >= 2:                   # FIN des deux côtés
                yield from vider(cle)
            elif c["octets"][sens] > OCTETS_MAX_PAR_SENS:
                # L14 : analyse intermédiaire, puis on repart à vide. Un message à cheval sur
                # la limite peut être perdu : compté.
                if statistiques is not None:
                    statistiques["connexions_decoupees"] = \
                        statistiques.get("connexions_decoupees", 0) + 1
                yield from vider(cle)
            if nb % VERIFIER_INACTIVITE_TOUS_LES == 0:
                for k in [k for k, v in connexions.items()
                          if ts - v["dernier"] > (DELAI_APRES_RST_S if v["rst"]
                                                  else DELAI_INACTIVITE_S)]:
                    yield from vider(k)
    for k in list(connexions):
        yield from vider(k)
    for cle in fragments:                            # restés incomplets à la fin
        perdus[cle[:2]] = perdus.get(cle[:2], 0) + 1
    if statistiques is not None and perdus:
        statistiques["fragments_perdus"] = perdus
    if statistiques is not None:
        statistiques["paquets"] = nb


def _cle_id(rpc):
    """Identifiant JSON-RPC comparable (texte ou nombre seulement), ou None. Le type compte :
    1 et "1" sont deux identifiants différents."""
    i = rpc.get("id")
    return f"{type(i).__name__}:{i}"[:200] if isinstance(i, (str, int, float)) else None


def _alerte(ts_iso, type_, cve, severite, serveur, client, methode, version,
            detail, **extra):
    """Construit une alerte au schéma commun (PCAP et Zeek)."""
    a = {
        "timestamp": ts_iso, "source": "mcp-rachidar", "type": type_,
        # 9B.1 : CVE de produit = exemple de la classe, jamais posée sur l'événement.
        "cve": None, "exemple_classe_cve": cve, "severite": severite,
        "serveur_ip": serveur[0], "serveur_port": serveur[1],
        "client_ip": client[0], "client_port": client[1],
        "methode": methode,
        "protocole_version": version["protocole_version"],
        "epoque": version["epoque"],
        "detail": detail,
    }
    a.update(extra)
    return a


def analyser_pcap(chemin_fichier, chemin_log=None, chemin_graphlog=None,
                  politique=None, fenetre=None):
    """politique : objet politique.Politique, ou None (pas de gouvernance).

    fenetre : (nom, instant de début) en capture directe, où chaque fichier est relu avec le
    précédent. Le début évite de compter deux fois les mêmes requêtes dans l'inventaire."""
    # Import paresseux : scapy n'est requis que pour lire un PCAP réel.
    try:
        import scapy.all  # noqa: F401
    except ImportError:
        print("[ERREUR] scapy est requis pour lire un PCAP. "
              "Installez-le : pip3 install scapy", file=sys.stderr)
        sys.exit(1)
    if not os.path.exists(chemin_fichier):
        print(f"[ERREUR] Fichier introuvable : {chemin_fichier}", file=sys.stderr)
        sys.exit(1)
    print(f"[MCP-RachiDAR] Lecture en flux : {chemin_fichier}", file=sys.stderr)
    statistiques = {}
    flux_tcp = {}

    serveurs_mcp = {}
    horodatages_appels = defaultdict(list)
    frequence_par_couple = defaultdict(list)
    alertes = []

    # Code HTTP de la première réponse de chaque flux TCP. Les alertes sont
    # gardées en mémoire jusqu'à la fin de la lecture pour recevoir ce code :
    # il distingue une tentative REJETÉE (4xx) d'une requête ACCEPTÉE (2xx),
    # ce qui change la priorité pour l'analyste (DESYNC_EN_TETE_CORPS).
    codes_flux = {}
    # Réponse 2xx portant une erreur JSON-RPC : la requête a été REFUSÉE par
    # le serveur au niveau du protocole, même si HTTP dit 200.
    erreurs_flux = set()
    # Réponse 2xx dont le résultat porte isError (erreur au niveau de l'OUTIL,
    # pas du protocole). Gardée ACCEPTE : un outil peut échouer après avoir
    # déjà agi. Signalée à titre d'information (docs/SEVERITE.md).
    erreurs_outil = set()
    # M9.6 / M9.7 : résultat PAR REQUÊTE, plus seulement par flux TCP. Défaut
    # trouvé sur un serveur tiers : un vrai client garde la connexion ouverte
    # (keep-alive) et y enchaîne plusieurs requêtes ; une seule réponse en
    # erreur (ex. 405 au GET du flux SSE) faisait classer en ERREUR un
    # tools/list réussi du même flux. En HTTP/1.1 sans pipelining, les réponses
    # suivent l'ordre des requêtes : la n-ième réponse d'un flux répond à sa
    # n-ième requête (requêtes non MCP comprises, comme ce GET).
    n_requetes = defaultdict(int)       # flux -> nombre de requêtes HTTP vues
    n_reponses = defaultdict(int)       # flux -> nombre de réponses vues
    codes_req = {}                      # (flux, n) -> code HTTP
    erreurs_req, erreurs_outil_req = set(), set()
    resultats_id = {}                   # (flux, n, identifiant JSON-RPC) -> result | error
    flux_non_confirmes = set()          # vus d'un seul côté (constat 13)

    # Mémorise, par (ip_serveur, port), le dernier agent identifié. Sert à
    # attribuer les tools/call suivants au bon agent sur l'époque héritée,
    # où seul initialize porte clientInfo.
    dernier_agent_par_serveur = {}
    agents_annonces = set()

    # Requêtes retenues pour la politique, évaluées APRÈS la lecture : un
    # serveur est identifié par l'ensemble des noms (Host) observés vers lui,
    # pas seulement par celui de sa première requête.
    requetes_politique = []
    hosts_par_serveur = defaultdict(set)

    # M10, audit du 2026-12-10 (constat 1) : le traitement d'UN message est isolé dans
    # cette fonction. Une donnée de type inattendu dans un seul message (params en liste,
    # nom d'outil en liste...) faisait lever une exception qui arrêtait l'analyse de TOUTE
    # la capture avant l'écriture des alertes : un paquet suffisait à rendre la sonde
    # aveugle. Désormais, un message fautif est ignoré et COMPTÉ, les autres sont traités.
    def _traiter_message(ts, ip_src, port_src, ip_dst, port_dst, msg):
        # M9.1 : tout échange avec NOTRE sonde active (requête qu'elle envoie
        # ou réponse qu'elle reçoit) est écarté, mais compté ; seulement s'il
        # correspond au JOURNAL de la sonde (adresse, port source, instant,
        # cible) : une adresse usurpée reste détectée.
        if politique and (
                politique.est_sonde_active(ip_src, port_src, ts, f"{ip_dst}:{port_dst}")
                or politique.est_sonde_active(ip_dst, port_dst, ts, f"{ip_src}:{port_src}")):
            if fenetre and ts < fenetre[1]:
                return                    # déjà compté avec le fichier précédent
            statistiques["sonde_active_ecartes"] = \
                statistiques.get("sonde_active_ecartes", 0) + 1
            statistiques.setdefault("sonde_active_adresses", set()).add(
                ip_src if ip_src in politique.sources_sonde_active else ip_dst)
            return
        # Le couple (ip_src, port_src) identifie le flux TCP du client : il
        # répond à la question de l'analyste "qui a envoyé cette requête ?"
        # et permet de relier chaque alerte à la vérité terrain d'un jeu de
        # données étiqueté, sans dépendre de l'ordre des alertes.
        ts_iso = datetime.fromtimestamp(ts, tz=timezone.utc).isoformat()
        premiere = msg["premiere_ligne"]
        requete = None
        if not premiere.startswith("HTTP/"):
            parties = premiere.split(" ")
            if len(parties) >= 3:
                requete = {"methode_http": parties[0], "chemin": parties[1],
                           "en_tetes": msg["en_tetes"], "corps": msg["corps"]}

        # ---- Cas 1 : c'est une REQUÊTE (client -> serveur) ----
        if requete:
            flux_req = (ip_src, port_src, ip_dst, port_dst)
            rang = msg.get("variante")           # lecture concurrente : même rang (L2)
            if rang is None:
                rang = n_requetes[flux_req]      # numéro de cette requête dans le flux
                n_requetes[flux_req] += 1
            if msg.get("connexion_confirmee") is False:
                flux_non_confirmes.add(flux_req)
            # L5 : chaque membre d'un lot est une requête à part entière.
            membres = [m for m in extraire_tous_json_rpc(requete["corps"]) if est_requete_mcp(m)]
            # L1 : jeu de caractères qui cache le JSON. Signalé même si on a su le lire, et
            # même si on n'a rien lu, dès que l'adresse ou les en-têtes disent « MCP ».
            suspect = charset_suspect(requete["en_tetes"])
            if suspect and (membres or requete["chemin"].split("?")[0].rstrip("/").endswith(
                    ("/mcp", "/sse", "/messages")) or "mcp-method" in requete["en_tetes"]):
                alertes.append(alerte_evasion(
                    ts_iso, "charset", (ip_dst, port_dst), (ip_src, port_src),
                    membres[0].get("method") if membres else None, f"charset={suspect}"))
                alertes[-1]["_rang"] = rang
            distincts = {}
            for m in membres:
                m = normaliser_rpc(m)                                   # M10 : types sûrs
                params = m.get("params") or {}
                identite = (m["method"], params.get("name"))
                if identite in distincts:        # même appel répété : compté, pas redétaillé
                    frequence_par_couple[(ip_src, ip_dst, port_dst)].append(ts)
                    continue
                if len(distincts) >= MEMBRES_LOT_MAX:
                    alertes.append(alerte_evasion(
                        ts_iso, "lot_excessif", (ip_dst, port_dst), (ip_src, port_src),
                        m["method"], f"plus de {MEMBRES_LOT_MAX}"))
                    alertes[-1]["_rang"] = rang
                    break
                distincts[identite] = True
                _traiter_requete(ts, ts_iso, ip_src, port_src, ip_dst, port_dst, requete, m, rang)
            return

        _traiter_reponse(ts_iso, ip_src, port_src, ip_dst, port_dst, msg, premiere)

    def _traiter_requete(ts, ts_iso, ip_src, port_src, ip_dst, port_dst, requete, rpc, rang):
        """UNE requête MCP (un membre de lot compte pour une requête)."""
        nb_alertes_avant = len(alertes)
        methode = rpc["method"]
        cle = (ip_dst, port_dst)
        client = (ip_src, port_src)
        en_tetes = requete["en_tetes"]
        version = detecter_version_protocole(en_tetes, rpc)

        if cle not in serveurs_mcp:
            serveurs_mcp[cle] = {
                "ip": ip_dst, "port": port_dst,
                "premiere_detection": ts,
                "methodes_observees": set(),
                "requetes_totales": 0, "requetes_sans_auth": 0,
                "incoherences_host": [], "tools_list_sans_auth": 0,
                "agents": set(), "outils": set(), "versions": set(),
                "epoques": set(),
            }
        srv = serveurs_mcp[cle]
        srv["methodes_observees"].add(methode)
        srv["requetes_totales"] += 1
        srv["epoques"].add(version["epoque"])
        if version["protocole_version"]:
            srv["versions"].add(version["protocole_version"])
        horodatages_appels[cle].append(ts)
        frequence_par_couple[(ip_src, ip_dst, port_dst)].append(ts)

        # Évaluation des règles via la source unique de vérité (même
        # fonction que le parser Zeek et la suite de tests).
        hotes = politique.hotes_declares(port_dst) if politique else None
        evaluation = evaluer_requete(
            en_tetes, methode, ip_dst, hotes,
            politique.domaines_internes if politique else None,
            politique.noms_courts_internes if politique else False)
        hosts_par_serveur[cle].add(en_tetes.get("host", ""))
        auth_absente = evaluation["auth_absente"]
        params = rpc.get("params") or {}

        # ---- Identification de l'agent ----
        # Époque héritée : clientInfo dans initialize. Époque moderne :
        # clientInfo dans le _meta de CHAQUE requête (pas de poignée de
        # main), ce qui rend l'attribution plus fiable.
        client_info = None
        if methode == "initialize":
            client_info = params.get("clientInfo", {})
        elif isinstance(params.get("_meta"), dict):
            client_info = params["_meta"].get(
                "io.modelcontextprotocol/clientInfo")
        if client_info:
            agent_id = identifiant_agent(client_info, ip_src)
            srv["agents"].add(agent_id)
            dernier_agent_par_serveur[cle] = agent_id
            if (agent_id, cle) not in agents_annonces:
                agents_annonces.add((agent_id, cle))
                ecrire_jsonl({
                    "timestamp": ts_iso, "evenement": "AGENT_CONNECTE",
                    "agent_id": agent_id,
                    "agent_nom": client_info.get("name", "inconnu"),
                    "agent_version": client_info.get("version", "inconnue"),
                    "serveur_ip": ip_dst, "serveur_port": port_dst,
                    "protocole_version": version["protocole_version"],
                    "epoque": version["epoque"],
                }, chemin_graphlog)

        # ---- Extraction appel d'outil depuis tools/call ----
        if methode == "tools/call":
            nom_outil = params.get("name", "outil-inconnu")
            agent_id = dernier_agent_par_serveur.get(
                cle, f"agent-non-identifie@{ip_src}"
            )
            srv["outils"].add(nom_outil)

            ecrire_jsonl({
                "timestamp": ts_iso, "evenement": "OUTIL_INVOQUE",
                "agent_id": agent_id, "outil": nom_outil,
                # M10 (audit, constat 14) : plus JAMAIS le contenu des arguments
                # (docs/DONNEES_PERSONNELLES.md) ; leur nombre suffit à l'analyse.
                "nb_arguments": len(params.get("arguments") or {}),
                "serveur_ip": ip_dst, "serveur_port": port_dst,
                "authentifie": not auth_absente,
                "protocole_version": version["protocole_version"],
                "epoque": version["epoque"],
            }, chemin_graphlog)

        # ---- Alertes de sécurité (pilotées par evaluer_requete) ----
        if "AUTH_ABSENTE" in evaluation["types_alertes"]:
            srv["requetes_sans_auth"] += 1
            alertes.append(_alerte(
                ts_iso, "AUTH_ABSENTE", "CVE-2025-49596", "CRITIQUE",
                cle, client, methode, version,
                "Requête MCP sans en-tête d'authentification"))

        if "REBINDING_DNS" in evaluation["types_alertes"]:
            valeur_host = evaluation["host_declare"]
            srv["incoherences_host"].append(valeur_host)
            alertes.append(_alerte(
                ts_iso, "REBINDING_DNS", "CVE-2025-66414", "HAUTE",
                cle, client, methode, version,
                f"En-tête Host '{valeur_host}' incohérent avec l'IP de "
                f"destination '{ip_dst}'",
                host_declare=valeur_host, ip_reelle=ip_dst,
                motif=evaluation["motif_rebinding"]))

        if "INVENTAIRE_OUTILS_EXPOSE" in evaluation["types_alertes"]:
            srv["tools_list_sans_auth"] += 1
            alertes.append(_alerte(
                ts_iso, "INVENTAIRE_OUTILS_EXPOSE", "CVE-2026-49257",
                "CRITIQUE", cle, client, "tools/list", version,
                "Inventaire des outils MCP accessible sans "
                "authentification, confused deputy potentiel"))

        requetes_politique.append((cle, client, methode, version,
                                   params.get("name") if methode == "tools/call"
                                   else None, ts_iso, rang, _cle_id(rpc)))

        # ---- Désynchronisation en-tête / corps (révision 2026-07-28) ----
        # La sévérité définitive dépend de la réponse du serveur : elle
        # est fixée après la lecture complète (voir plus bas).
        desaccords = verifier_desync(en_tetes, rpc)
        if desaccords:
            resume = "; ".join(
                f"{d['entete']}='{d['valeur_entete']}' contre corps="
                f"'{d['valeur_corps']}'" for d in desaccords)
            alertes.append(_alerte(
                ts_iso, "DESYNC_EN_TETE_CORPS", None, "HAUTE",
                cle, client, methode, version,
                f"En-têtes MCP en contradiction avec le corps JSON-RPC : "
                f"{resume}", desaccords=desaccords))

        for a in alertes[nb_alertes_avant:]:
            a["_rang"] = rang                # réponse à rattacher : la n-ième
            a["_id"] = _cle_id(rpc)          # et, dans un lot, celle du même identifiant

    def _traiter_reponse(ts_iso, ip_src, port_src, ip_dst, port_dst, msg, premiere):
        # ---- Cas 2 : c'est une RÉPONSE (serveur -> client) ----
        if premiere.startswith("HTTP/"):
            # Code HTTP : premier mot après "HTTP/1.1". Seule la première
            # réponse d'un flux compte (une requête par flux dans le labo ;
            # avec keep-alive, ce serait une approximation, voir limites).
            flux = (ip_dst, port_dst, ip_src, port_src)
            variante = msg.get("variante")
            rang = variante
            if rang is None:
                rang = n_reponses[flux]
                n_reponses[flux] += 1
            try:
                code = int(premiere.split(" ", 2)[1])
            except (IndexError, ValueError):
                code = None
            if flux not in codes_flux and code is not None:
                codes_flux[flux] = code
            # L4 : deux réponses concurrentes au même rang. On retient la plus GRAVE (le
            # succès) : sinon un faux 401 glissé dans la capture affichait « serveur protégé ».
            succes = code is not None and 200 <= code < 300
            if code is not None and (variante is None or (flux, rang) not in codes_req or succes):
                codes_req[(flux, rang)] = code
                if variante is not None and succes:
                    codes_flux[flux] = code

            reponses = [normaliser_rpc(r) for r in extraire_tous_json_rpc(msg["corps"])]
            for r in reponses:                   # L5 : résultat de CHAQUE membre d'un lot
                if "error" in r or "result" in r:
                    etat = "error" if "error" in r else "result"
                    if resultats_id.get((flux, rang, _cle_id(r))) != "result":
                        resultats_id[(flux, rang, _cle_id(r))] = etat
            # Le message qui décide est la réponse (résultat ou erreur), pas une notification
            # d'avancement qui la précède dans un flux SSE.
            rpc = next((r for r in reponses if "result" in r),
                       next((r for r in reponses if "error" in r),
                            reponses[0] if reponses else None))
            if not rpc:
                return
            if "error" in rpc:
                erreurs_flux.add(flux)
                erreurs_req.add((flux, rang))
            elif isinstance(rpc.get("result"), dict) and rpc["result"].get("isError"):
                erreurs_outil.add(flux)
                erreurs_outil_req.add((flux, rang))

            resultat = rpc.get("result") or {}
            # 9B.5 : IDENTITÉ annoncée par le serveur, pour distinguer deux
            # serveurs qui se succèdent à la même adresse. Deux emplacements :
            # result.serverInfo (initialize, révisions jusqu'à 2025-11-25) et
            # result._meta["io.modelcontextprotocol/serverInfo"] (révision
            # 2026-07-28 : SHOULD sur CHAQUE résultat ; déclaratif, « not
            # verified by the protocol », spécification lue le 2026-11-12). On
            # garde le nom et la version, bornés ; jamais d'autre champ.
            info = None
            if isinstance(resultat, dict):
                meta = resultat.get("_meta")
                info = resultat.get("serverInfo") or (
                    meta.get("io.modelcontextprotocol/serverInfo") if isinstance(meta, dict) else None)
            if isinstance(info, dict) and (info.get("name") or info.get("version")):
                ecrire_jsonl({
                    "timestamp": ts_iso, "evenement": "IDENTITE_SERVEUR",
                    "serveur_ip": ip_src, "serveur_port": port_src,
                    "client_ip": ip_dst, "client_port": port_dst,
                    "nom": str(info.get("name") or "")[:200],
                    "version": str(info.get("version") or "")[:100],
                }, chemin_graphlog)
            tools = resultat.get("tools") if isinstance(resultat, dict) else None
            if tools:
                # 9B.5 : empreinte de la LISTE d'outils (SHA-256 des noms triés) :
                # un autre logiciel à la même adresse expose d'autres outils.
                noms = sorted({str(o.get("name", "")) for o in tools if isinstance(o, dict)})
                ecrire_jsonl({
                    "timestamp": ts_iso, "evenement": "IDENTITE_SERVEUR",
                    "serveur_ip": ip_src, "serveur_port": port_src,
                    "client_ip": ip_dst, "client_port": port_dst,
                    "empreinte_outils": hashlib.sha256("\n".join(noms).encode()).hexdigest()[:16],
                }, chemin_graphlog)
                # Ici, port_dst est le port du CLIENT (la réponse part du
                # serveur), donc on utilise ip_src (le serveur qui répond)
                # et on retrouve son port depuis la source du paquet.
                port_serveur = port_src
                cle = (ip_src, port_serveur)

                for outil in tools:
                    ecrire_jsonl({
                        "timestamp": ts_iso, "evenement": "OUTIL_EXPOSE",
                        "outil": outil.get("name", "sans-nom"),
                        "description": outil.get("description", ""),
                        "serveur_ip": ip_src, "serveur_port": port_serveur
                    }, chemin_graphlog)

                    if cle in serveurs_mcp:
                        serveurs_mcp[cle]["outils"].add(
                            outil.get("name", "sans-nom"))

    for ts, ip_src, port_src, ip_dst, port_dst, msg in messages_http_en_flux(
            chemin_fichier, statistiques, flux_tcp):
        try:
            _traiter_message(ts, ip_src, port_src, ip_dst, port_dst, msg)
        except Exception as e:        # filet de sécurité : jamais d'arrêt global
            statistiques["messages_ignores"] = statistiques.get("messages_ignores", 0) + 1
            statistiques.setdefault("erreurs_messages", {})
            nom = type(e).__name__
            statistiques["erreurs_messages"][nom] = statistiques["erreurs_messages"].get(nom, 0) + 1

    if statistiques.get("messages_ignores"):
        print(f"[AVERTISSEMENT] {statistiques['messages_ignores']} message(s) HTTP mal formé(s) "
              f"ignoré(s) : {statistiques['erreurs_messages']}", file=sys.stderr)

    if statistiques.get("sonde_active_ecartes"):
        print(f"[MCP-RachiDAR] {statistiques['sonde_active_ecartes']} message(s) "
              "HTTP échangé(s) avec la sonde active écarté(s) (adresses_source)",
              file=sys.stderr)
        ecrire_jsonl(evenement_ecartes(statistiques["sonde_active_ecartes"],
                                       statistiques["sonde_active_adresses"]), chemin_graphlog)
    print(f"[MCP-RachiDAR] {statistiques.get('paquets', 0)} paquets lus",
          file=sys.stderr)

    # ---- Politique déclarative (gouvernance) ----
    for cle, client, methode, version, outil, ts_iso, rang, ident in requetes_politique:
        nouvelles = alertes_politique_requete(
            politique, cle, client, methode, version, outil,
            hosts_par_serveur[cle], ts_iso)
        for a in nouvelles:
            a["_rang"], a["_id"] = rang, ident
        alertes.extend(nouvelles)

    # ---- Résultat de la requête (M4.1) et sévérité qui en dépend ----
    resultats_serveur = defaultdict(list)
    for a in alertes:
        flux = (a["client_ip"], a["client_port"], a["serveur_ip"], a["serveur_port"])
        rang, ident = a.pop("_rang", None), a.pop("_id", None)
        if rang is not None and (flux, rang) in codes_req:
            # Réponse de CETTE requête (appariement par rang dans le flux, puis par
            # identifiant JSON-RPC quand la réponse le porte : lots).
            a["code_http"] = codes_req[(flux, rang)]
            etat = resultats_id.get((flux, rang, ident)) if ident is not None else None
            a["resultat"] = resultat_reponse(
                a["code_http"], etat == "error" if etat else (flux, rang) in erreurs_req)
            erreur_outil = (flux, rang) in erreurs_outil_req
        else:
            # Repli (réponse absente de la capture) : comportement d'avant.
            a["code_http"] = codes_flux.get(flux)
            a["resultat"] = resultat_reponse(a["code_http"], flux in erreurs_flux)
            erreur_outil = flux in erreurs_outil
        if erreur_outil:
            a["erreur_outil"] = True
        a["severite"] = severite_selon_resultat(a["type"], a["resultat"], a["severite"])
        if flux in flux_non_confirmes:
            # Audit, constat 13 : rien n'est vu en retour (ni SYN-ACK ni donnée). Le
            # trafic peut être forgé à l'aveugle : on le signale, sans crier au feu.
            a["connexion_confirmee"] = False
            if a["severite"] in ("HAUTE", "CRITIQUE"):
                a["severite"] = "MOYENNE"
    # Résultat de CHAQUE requête vers chaque serveur (pas seulement celles qui
    # ont une alerte) pour qualifier les alertes de niveau serveur.
    for ((ip_c, port_c, ip_s, port_s), rang), code in codes_req.items():
        resultats_serveur[(ip_s, port_s)].append(
            resultat_reponse(code, ((ip_c, port_c, ip_s, port_s), rang) in erreurs_req))

    # ---- Anomalies de transport (L2, L3, L10) : seulement vers un serveur MCP connu de la
    # capture ou de la politique. Ailleurs, ce trafic ne nous regarde pas.
    ip_connues = {ip for ip, _p in serveurs_mcp} | (
        {s["ip"] for s in politique.serveurs if s["ip"]} if politique else set())
    iso = lambda t: datetime.fromtimestamp(t, tz=timezone.utc).isoformat()
    vues = set()
    for motif, ts_a, ip_a, port_a, ip_b, port_b, mcp in statistiques.get("evasions", []):
        if (ip_a, port_a) in serveurs_mcp or (ip_a in ip_connues and ip_b not in ip_connues):
            ip_a, port_a, ip_b, port_b = ip_b, port_b, ip_a, port_a        # client d'abord
        if (mcp or ip_b in ip_connues) and (motif, ip_a, port_a, ip_b, port_b) not in vues:
            vues.add((motif, ip_a, port_a, ip_b, port_b))
            alertes.append(alerte_evasion(iso(ts_a), motif, (ip_b, port_b), (ip_a, port_a)))
            alertes[-1]["resultat"] = "INCONNU"
    for (ip_a, ip_b), nb_perdus in sorted(statistiques.get("fragments_perdus", {}).items()):
        if ip_b in ip_connues:
            alertes.append(alerte_evasion(datetime.now(timezone.utc).isoformat(),
                                          "fragments_perdus", (ip_b, None), (ip_a, None),
                                          precision=f"{nb_perdus} paquet(s)"))
            alertes[-1]["resultat"] = "INCONNU"
    for cle_stat, texte in (
            ("fragments_perdus", "adresse(s) ont envoyé des paquets fragmentés jamais recollés"),
            ("connexions_decoupees", "connexion(s) trop volumineuse(s) analysée(s) par morceaux"),
            ("connexions_evincees", "connexion(s) libérée(s) avant leur fin (trop de connexions)")):
        n = statistiques.get(cle_stat)
        if n:
            print(f"[AVERTISSEMENT] {n if isinstance(n, int) else len(n)} {texte}", file=sys.stderr)
    debut_niveau_serveur = len(alertes)

    # ---- Alerte fréquence anormale ----
    # ---- Fréquence anormale (M4.2) : par couple (client, serveur), seuil
    # calibré (mcp_common) ou fixé par la politique ----
    alertes.extend(alertes_frequence(
        frequence_par_couple,
        politique.frequence_fenetre if politique else FREQUENCE_FENETRE_DEFAUT,
        politique.frequence_seuil if politique else FREQUENCE_SEUIL_DEFAUT,
        datetime.now(timezone.utc).isoformat()))

    alertes.extend(alertes_serveurs_non_declares(
        politique, hosts_par_serveur, datetime.now(timezone.utc).isoformat()))
    # Usurpation d'identité de serveur (M4.6) : même (IP, port) sous plusieurs
    # identités d'hôte. Indépendant de la politique (signal intrinsèque).
    alertes.extend(alertes_hotes_multiples(
        hosts_par_serveur, datetime.now(timezone.utc).isoformat()))
    # Connectivité sortante (M4.9) : une IP de serveur MCP (détectée ou
    # déclarée) qui initie une connexion vers une destination non déclarée.
    ip_serveurs = {ip for ip, _port in serveurs_mcp}
    if politique:
        ip_serveurs |= {s["ip"] for s in politique.serveurs if s["ip"]}
    alertes.extend(alertes_connectivite_sortante(
        itertools.chain(flux_tcp, sorted(statistiques.get("sorties_udp", set()), key=str),
                        sorted(statistiques.get("sorties_devinees", set()) - set(flux_tcp), key=str)),
        ip_serveurs, politique, datetime.now(timezone.utc).isoformat(),
        confirmes=statistiques.get("sorties_confirmees", set())))
    for a in alertes[debut_niveau_serveur:]:
        # CONNECTIVITE_SORTANTE_NON_DECLAREE n'a pas de port serveur côté MCP
        # (c'est un flux sortant) : son résultat reste INCONNU, sa sévérité
        # fixée à l'émission.
        if "serveur_port" not in a:
            a.setdefault("resultat", "INCONNU")
            continue
        a["resultat"] = resultat_serveur(
            resultats_serveur.get((a["serveur_ip"], a["serveur_port"]), []))
        a["severite"] = severite_selon_resultat(a["type"], a["resultat"], a["severite"])

    # 9B.6 : nom TLS inconnu vers un serveur déclaré (résultat fixé : INCONNU,
    # la poignée de main ne dit pas ce que fait le navigateur ensuite).
    alertes.extend(alertes_sni_rebinding(statistiques.get("sni", []), politique))

    for a in alertes:
        ecrire_jsonl(a, chemin_log)

    # ---- Éphémérité : une observation par serveur et par fenêtre ----
    for cle, ts_list in horodatages_appels.items():
        srv = serveurs_mcp[cle]
        if fenetre:
            ts_list = [t for t in ts_list if t >= fenetre[1]]
            if not ts_list:
                continue                  # vu seulement dans le fichier précédent : déjà compté
        ecrire_jsonl(evenement_serveur_observe(
            cle[0], cle[1], min(ts_list), max(ts_list), len(ts_list),
            fenetre[0] if fenetre else chemin_fichier, srv["versions"], srv["epoques"],
            **(politique.reconnaitre(cle[0], cle[1], hosts_par_serveur[cle]) if politique else {})),
            chemin_graphlog)

    rapport = {
        "genere_le": datetime.now(timezone.utc).isoformat(),
        "version": "3.1",
        "fichier_pcap": chemin_fichier,
        "fichier_log": chemin_log,
        "fichier_graphlog": chemin_graphlog,
        # M10 (audit) : messages mal formés ignorés, par type d'erreur ; un SOC doit savoir
        # que des messages ont été écartés, sans que l'analyse s'arrête pour autant.
        "messages_ignores": statistiques.get("messages_ignores", 0),
        "erreurs_messages": statistiques.get("erreurs_messages", {}),
        "resume": {
            "serveurs_mcp_detectes": len(serveurs_mcp),
            "alertes_totales": len(alertes),
            "critique": sum(1 for a in alertes if a["severite"] == "CRITIQUE"),
            "haute": sum(1 for a in alertes if a["severite"] == "HAUTE"),
            "moyenne": sum(1 for a in alertes if a["severite"] == "MOYENNE"),
            "basse": sum(1 for a in alertes if a["severite"] == "BASSE")
        },
        "serveurs_mcp": [
            {
                "ip": v["ip"], "port": v["port"],
                "methodes_observees": sorted(v["methodes_observees"]),
                "requetes_totales": v["requetes_totales"],
                "requetes_sans_auth": v["requetes_sans_auth"],
                "incoherences_host": v["incoherences_host"],
                "tools_list_sans_auth": v["tools_list_sans_auth"],
                "agents_observes": sorted(v["agents"]),
                "outils_observes": sorted(v["outils"]),
                "versions_protocole": sorted(v["versions"]),
                "epoques": sorted(v["epoques"]),
            }
            for v in serveurs_mcp.values()
        ],
        "alertes": alertes
    }
    return rapport


def main():
    os.umask(0o077)      # fichiers produits lisibles par leur seul propriétaire (L18)
    parser = argparse.ArgumentParser(
        description="MCP-RachiDAR : analyseur d'empreinte protocolaire MCP "
                    "(sécurité + graphe agents/outils)")
    parser.add_argument("pcap", help="Chemin vers le fichier PCAP à analyser")
    parser.add_argument("--output", "-o", default=None,
                        help="Fichier de sortie JSON complet")
    parser.add_argument("--logfile", "-l", default=None,
                        help="Fichier JSON Lines des alertes de sécurité (Wazuh)")
    parser.add_argument("--graphlog", "-g", default=None,
                        help="Fichier JSON Lines des événements de graphe "
                             "agents/outils (Neo4j)")
    parser.add_argument("--politique", "-p", default=None,
                        help="Politique déclarative YAML (ex. "
                             "policy/mcp_autorises.yml) : active les alertes "
                             "de gouvernance et les noms DNS légitimes")
    args = parser.parse_args()

    politique = Politique.charger(args.politique) if args.politique else None
    rapport = analyser_pcap(args.pcap, chemin_log=args.logfile,
                            chemin_graphlog=args.graphlog, politique=politique)
    sortie = json.dumps(rapport, indent=2, ensure_ascii=False)

    if args.output:
        with open(args.output, "w", encoding="utf-8") as f:
            f.write(sortie)
        print(f"[MCP-RachiDAR] Rapport JSON écrit dans : {args.output}",
              file=sys.stderr)
    else:
        print(sortie)

    if args.logfile:
        nb = rapport["resume"]["alertes_totales"]
        print(f"[MCP-RachiDAR] {nb} alerte(s) de sécurité écrite(s) dans : "
              f"{args.logfile}", file=sys.stderr)
    if args.graphlog:
        print(f"[MCP-RachiDAR] Événements de graphe écrits dans : "
              f"{args.graphlog}", file=sys.stderr)


if __name__ == "__main__":
    main()
