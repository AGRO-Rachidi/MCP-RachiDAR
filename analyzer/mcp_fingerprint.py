#!/usr/bin/env python3
"""
MCP-SENTINEL, Analyseur d'empreinte protocolaire MCP (version officielle).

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
      --logfile logs/mcp-sentinel.log \\
      --graphlog logs/mcp-graph.log

Auteur : AGRO-Rachidi (MCP-SENTINEL)
"""

import hashlib
import os
import sys
import json
import argparse
import bisect
from datetime import datetime, timezone
from collections import defaultdict

# Briques partagées (aucune dépendance scapy).
from mcp_common import (
    normaliser_rpc,
    MCP_METHODS, AUTH_HEADERS, est_requete_mcp,
    ecrire_jsonl, extraire_payload,
    parser_requete_http, parser_reponse_http, extraire_json_rpc,
    verifier_auth_absente, verifier_incoherence_host,
    evaluer_requete, identifiant_agent,
    detecter_version_protocole, verifier_desync,
    resultat_reponse, severite_selon_resultat, resultat_serveur,
    evenement_serveur_observe, reassembler_flux, decouper_messages_http,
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
MORCEAUX_MAX = 64             # morceaux par paquet


def _segment_tcp(paquet, fragments):
    """(ip_src, ip_dst, segment TCP, charge utile) ou None.

    Audit du 2026-12-10, constat 8 : IPv6 et paquets IPv4 fragmentés étaient ignorés, donc
    invisibles. Et la charge utile est bornée par la longueur annoncée par IP : les trames
    courtes sont complétées par des octets nuls (bourrage Ethernet, 60 octets au moins) que
    scapy rend comme une charge, ce qui polluait le flux réassemblé.
    """
    from scapy.all import IP, IPv6, TCP
    if paquet.haslayer(TCP):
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
    if not paquet.haslayer(IP):
        return None
    ip = paquet[IP]
    if ip.proto != 6 or not (ip.frag or ip.flags.MF):
        return None
    cle = (ip.src, ip.dst, ip.proto, ip.id)
    if cle not in fragments and len(fragments) >= FRAGMENTS_MAX:
        fragments.pop(next(iter(fragments)))               # le plus ancien
    f = fragments.setdefault(cle, {"morceaux": {}, "total": None})
    octets = bytes(ip.payload)
    if ip.len:
        octets = octets[:max(ip.len - (ip.ihl or 5) * 4, 0)]
    if len(f["morceaux"]) < MORCEAUX_MAX:
        f["morceaux"].setdefault(ip.frag * 8, octets)
    if not ip.flags.MF:
        f["total"] = ip.frag * 8 + len(octets)
    if f["total"] is None:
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
    from scapy.all import PcapReader, TCP

    fragments = {}    # (src, dst, protocole, id) -> morceaux d'un paquet IP fragmenté
    connexions = {}   # cle -> {"sens": {sens: [segments]}, "fin": set(), "dernier": ts}

    def cle_de(a, pa, b, pb):
        return (a, pa, b, pb) if (a, pa) <= (b, pb) else (b, pb, a, pa)

    def vider(cle):
        c = connexions.pop(cle)
        sortie = []
        flux_sens = {s: reassembler_flux(segs) for s, segs in c["sens"].items()}
        messages = {s: decouper_messages_http(f) for s, (f, _r) in flux_sens.items()}
        # Audit, constat 13 : des paquets d'un seul côté, sans SYN-ACK ni donnée en retour,
        # peuvent être forgés à l'aveugle. Signalé ici, sévérité plafonnée plus loin.
        confirmee = c["syn_ack"] or len(c["sens"]) >= 2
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
        sortie.sort(key=lambda x: x[0])
        return sortie

    nb = 0
    with PcapReader(chemin_fichier) as lecteur:
        for paquet in lecteur:
            nb += 1
            ts = float(paquet.time)
            lu = _segment_tcp(paquet, fragments)
            if lu is None:
                continue
            ip_s, ip_d, tcp, charge = lu
            cle = cle_de(ip_s, tcp.sport, ip_d, tcp.dport)
            c = connexions.setdefault(cle, {"sens": defaultdict(list),
                                            "fin": set(), "dernier": ts,
                                            "syn_ack": False})
            c["dernier"] = ts
            if charge:
                c["sens"][(ip_s, tcp.sport, ip_d, tcp.dport)].append((tcp.seq, ts, charge))
                # 9B.6 : nom TLS (SNI) relevé au passage, sans seconde lecture :
                # le ClientHello tient dans le premier segment du client.
                if statistiques is not None and charge[:1] == b"\x16":
                    sni = extraire_sni(charge)
                    if sni:
                        statistiques.setdefault("sni", []).append(
                            (ts, ip_s, tcp.sport, ip_d, tcp.dport, sni))
            drapeaux = int(tcp.flags)
            if drapeaux & 0x12 == 0x12:
                c["syn_ack"] = True
            if flux_tcp is not None and (drapeaux & 0x02) and not (drapeaux & 0x10):
                # SYN sans ACK : ce paquet ouvre la connexion, src = initiateur.
                k = (ip_s, ip_d, tcp.dport)
                flux_tcp[k] = flux_tcp.get(k, 0) + 1
            if drapeaux & 0x01:                      # FIN
                c["fin"].add((ip_s, tcp.sport))
            if drapeaux & 0x04 or len(c["fin"]) >= 2:  # RST, ou FIN des deux côtés
                yield from vider(cle)
            if nb % VERIFIER_INACTIVITE_TOUS_LES == 0:
                for k in [k for k, v in connexions.items()
                          if ts - v["dernier"] > DELAI_INACTIVITE_S]:
                    yield from vider(k)
    for k in list(connexions):
        yield from vider(k)
    if statistiques is not None:
        statistiques["paquets"] = nb


def _alerte(ts_iso, type_, cve, severite, serveur, client, methode, version,
            detail, **extra):
    """Construit une alerte au schéma commun (PCAP et Zeek)."""
    a = {
        "timestamp": ts_iso, "source": "mcp-sentinel", "type": type_,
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
                  politique=None):
    """politique : objet politique.Politique, ou None (pas de gouvernance)."""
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
    print(f"[MCP-SENTINEL] Lecture en flux : {chemin_fichier}", file=sys.stderr)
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
            statistiques["sonde_active_ecartes"] = \
                statistiques.get("sonde_active_ecartes", 0) + 1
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
            rang = n_requetes[flux_req]          # numéro de cette requête dans le flux
            n_requetes[flux_req] += 1
            if msg.get("connexion_confirmee") is False:
                flux_non_confirmes.add(flux_req)
            nb_alertes_avant = len(alertes)
            rpc = normaliser_rpc(extraire_json_rpc(requete["corps"]))   # M10 : types sûrs
            if not rpc or not est_requete_mcp(rpc):
                return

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
                                       else None, ts_iso, rang))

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
            return

        # ---- Cas 2 : c'est une RÉPONSE (serveur -> client) ----
        if premiere.startswith("HTTP/"):
            # Code HTTP : premier mot après "HTTP/1.1". Seule la première
            # réponse d'un flux compte (une requête par flux dans le labo ;
            # avec keep-alive, ce serait une approximation, voir limites).
            flux = (ip_dst, port_dst, ip_src, port_src)
            rang = n_reponses[flux]
            n_reponses[flux] += 1
            try:
                code = int(premiere.split(" ", 2)[1])
            except (IndexError, ValueError):
                code = None
            if flux not in codes_flux and code is not None:
                codes_flux[flux] = code
            if code is not None:
                codes_req[(flux, rang)] = code

            rpc = normaliser_rpc(extraire_json_rpc(msg["corps"]))       # M10 : types sûrs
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
        print(f"[MCP-SENTINEL] {statistiques['sonde_active_ecartes']} message(s) "
              "HTTP échangé(s) avec la sonde active écarté(s) (adresses_source)",
              file=sys.stderr)
    print(f"[MCP-SENTINEL] {statistiques.get('paquets', 0)} paquets lus",
          file=sys.stderr)

    # ---- Politique déclarative (gouvernance) ----
    for cle, client, methode, version, outil, ts_iso, rang in requetes_politique:
        nouvelles = alertes_politique_requete(
            politique, cle, client, methode, version, outil,
            hosts_par_serveur[cle], ts_iso)
        for a in nouvelles:
            a["_rang"] = rang
        alertes.extend(nouvelles)

    # ---- Résultat de la requête (M4.1) et sévérité qui en dépend ----
    resultats_serveur = defaultdict(list)
    for a in alertes:
        flux = (a["client_ip"], a["client_port"], a["serveur_ip"], a["serveur_port"])
        rang = a.pop("_rang", None)
        if rang is not None and (flux, rang) in codes_req:
            # Réponse de CETTE requête (appariement par rang dans le flux).
            a["code_http"] = codes_req[(flux, rang)]
            a["resultat"] = resultat_reponse(a["code_http"], (flux, rang) in erreurs_req)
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
        ((ini, dst, port) for (ini, dst, port) in flux_tcp),
        ip_serveurs, politique, datetime.now(timezone.utc).isoformat()))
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
        ecrire_jsonl(evenement_serveur_observe(
            cle[0], cle[1], min(ts_list), max(ts_list), len(ts_list),
            chemin_fichier, srv["versions"], srv["epoques"],
            declare=(politique.entree_pour(cle[0], cle[1], hosts_par_serveur[cle])
                     is not None) if politique else None), chemin_graphlog)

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
    parser = argparse.ArgumentParser(
        description="MCP-SENTINEL : analyseur d'empreinte protocolaire MCP "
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
        print(f"[MCP-SENTINEL] Rapport JSON écrit dans : {args.output}",
              file=sys.stderr)
    else:
        print(sortie)

    if args.logfile:
        nb = rapport["resume"]["alertes_totales"]
        print(f"[MCP-SENTINEL] {nb} alerte(s) de sécurité écrite(s) dans : "
              f"{args.logfile}", file=sys.stderr)
    if args.graphlog:
        print(f"[MCP-SENTINEL] Événements de graphe écrits dans : "
              f"{args.graphlog}", file=sys.stderr)


if __name__ == "__main__":
    main()
