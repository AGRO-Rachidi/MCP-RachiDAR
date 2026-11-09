#!/usr/bin/env python3
"""
MCP-SENTINEL : usage de serveurs MCP PUBLICS connus (M9.2).

POURQUOI. Un poste interne qui parle à un serveur MCP public (SaaS) fait sortir
des données de l'organisation vers un outil d'IA tiers, souvent sans que le SOC
le sache (« shadow AI »). Le contenu est chiffré, mais deux métadonnées restent
en clair : le NOM demandé dans la poignée de main TLS (SNI) et la requête DNS.
On les compare aux points d'accès distants publiés dans le registre MCP
officiel (instantané daté, scripts/telecharger_registre_mcp.py).

Alerte : MCP_EXTERNE_UTILISE, avec la preuve (sni : connexion TLS établie vers
ce nom ; dns : nom seulement résolu) et les entrées du registre concernées.

Prudence contre les faux positifs (choix écrits) :
  - seuls les noms d'hôte EXACTS sont indexés ; un hôte modèle
    (« {tenant}.exemple.com ») est écarté et compté, car son suffixe peut
    désigner tout un hébergeur ;
  - un hôte générique (sans « mcp » dans le nom, ex. api.exemple.com/mcp) sert
    aussi d'autres API : l'alerte le dit (nom_evocateur_mcp = false) et sa
    sévérité est plus basse ;
  - la politique liste les services MCP externes AUTORISÉS
    (mcp_externes_autorises) : aucun signalement pour eux.
Sévérités (à valider humainement, M13.7) : SNI et nom évocateur MOYENNE ;
SNI et nom générique BASSE ; DNS seul BASSE.
"""

import argparse
import gzip
import json
import os
import sys
from datetime import datetime, timezone
from urllib.parse import urlsplit

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from mcp_common import ecrire_jsonl  # noqa: E402
from zeek_parser import lire_http_log  # noqa: E402  (lit tout journal Zeek)

TYPE = "MCP_EXTERNE_UTILISE"


class Registre:
    """Index nom d'hôte -> serveurs du registre qui l'exposent."""

    def __init__(self, instantane):
        self.meta = {k: instantane.get(k) for k in
                     ("source", "telecharge_le", "nb_serveurs", "licence")}
        self.hotes = {}
        self.hotes_modeles = 0       # hôtes avec variable : écartés, comptés
        for s in instantane.get("serveurs") or []:
            # Seuls les serveurs SUPPRIMÉS sont écartés : un point d'accès
            # « deprecated » peut encore être en service.
            if s.get("status") == "deleted":
                continue
            for r in s.get("remotes") or []:
                try:
                    morceaux = urlsplit(r["url"])
                    hote = (morceaux.hostname or "").lower().rstrip(".")
                except ValueError:
                    continue
                if "{" in morceaux.netloc or "}" in morceaux.netloc:
                    self.hotes_modeles += 1      # hôte modèle : jamais indexé
                    continue
                if not hote:
                    continue
                self.hotes.setdefault(hote, set()).add(s["name"])

    @classmethod
    def charger(cls, chemin):
        # L'instantané versionné est compressé (gzip reproductible, 12 Mo en clair).
        ouvrir = gzip.open if str(chemin).endswith(".gz") else open
        with ouvrir(chemin, "rt", encoding="utf-8") as f:
            return cls(json.load(f))

    def chercher(self, nom):
        nom = (nom or "").lower().rstrip(".")
        return sorted(self.hotes.get(nom, ()))

    def statistiques(self):
        evoc = sum(1 for h in self.hotes if "mcp" in h)
        return {"hotes_indexes": len(self.hotes), "hotes_evocateurs_mcp": evoc,
                "hotes_generiques": len(self.hotes) - evoc,
                "hotes_modeles_ecartes": self.hotes_modeles,
                "hotes_partages": sum(1 for v in self.hotes.values() if len(v) > 1)}


def _autorises(politique_donnees):
    return {str(x).lower() for x in
            (politique_donnees or {}).get("mcp_externes_autorises") or []}


def _iso(ts):
    """Horodatage ISO 8601 UTC, comme toutes les alertes de MCP-SENTINEL
    (Zeek donne des secondes depuis 1970, tls_metadata déjà une chaîne ISO)."""
    if isinstance(ts, (int, float)):
        return datetime.fromtimestamp(ts, tz=timezone.utc).isoformat()
    return ts


def _alerte(ts, client, serveur_ip, serveur_port, nom, preuve, entrees, registre):
    evocateur = "mcp" in nom
    if preuve == "sni":
        severite = "MOYENNE" if evocateur else "BASSE"
    else:
        severite = "BASSE"
    return {
        "timestamp": _iso(ts), "source": "mcp-sentinel", "type": TYPE, "cve": None,
        "severite": severite, "client_ip": client,
        "serveur_ip": serveur_ip, "serveur_port": serveur_port,
        "nom": nom, "preuve": preuve, "nom_evocateur_mcp": evocateur,
        "entrees_registre": entrees[:10], "nb_entrees_registre": len(entrees),
        "registre": registre.meta.get("telecharge_le"),
        "detail": (f"Le poste {client} {'se connecte en TLS à' if preuve == 'sni' else 'résout'} "
                   f"{nom}, point d'accès d'un serveur MCP public du registre officiel"
                   + ("" if evocateur else " (nom générique : peut servir d'autres API)")),
    }


def detecter(observations, registre, autorises=()):
    """observations : itérable de dicts (ts, client, serveur_ip, serveur_port,
    nom, preuve). Une alerte par (client, nom, preuve) ; un DNS suivi d'une
    connexion TLS au même nom n'est signalé qu'une fois, avec la preuve forte."""
    autorises = {a.lower() for a in autorises}
    vues, alertes = {}, []
    for o in sorted(observations, key=lambda o: 0 if o["preuve"] == "sni" else 1):
        nom = (o["nom"] or "").lower().rstrip(".")
        entrees = registre.chercher(nom)
        if not entrees:
            continue
        if nom in autorises or any(e.lower() in autorises for e in entrees):
            continue
        cle = (o["client"], nom)
        if cle in vues:
            continue                 # déjà signalé (preuve SNI prioritaire)
        vues[cle] = True
        alertes.append(_alerte(o["ts"], o["client"], o.get("serveur_ip"),
                               o.get("serveur_port"), nom, o["preuve"], entrees, registre))
    return alertes


def observations_zeek(ssl_log=None, dns_log=None):
    obs = []
    if ssl_log and os.path.exists(ssl_log):
        for e in lire_http_log(ssl_log):
            if e.get("server_name") not in (None, "", "-"):
                obs.append({"ts": e.get("ts"), "client": e.get("id.orig_h"),
                            "serveur_ip": e.get("id.resp_h"),
                            "serveur_port": e.get("id.resp_p"),
                            "nom": e["server_name"], "preuve": "sni"})
    if dns_log and os.path.exists(dns_log):
        for e in lire_http_log(dns_log):
            if e.get("query") not in (None, "", "-"):
                obs.append({"ts": e.get("ts"), "client": e.get("id.orig_h"),
                            "serveur_ip": None, "serveur_port": None,
                            "nom": e["query"], "preuve": "dns"})
    return obs


def observations_tls_pcap(evenements):
    """Événements MCP_TLS_OBSERVE de tls_metadata.analyser_tls (sonde PCAP)."""
    return [{"ts": e.get("timestamp"), "client": e.get("client_ip"),
             "serveur_ip": e.get("serveur_ip"), "serveur_port": e.get("serveur_port"),
             "nom": e["sni"], "preuve": "sni"} for e in evenements if e.get("sni")]


def main():
    ap = argparse.ArgumentParser(description="Usage de serveurs MCP publics du registre")
    ap.add_argument("-r", "--registre", required=True, help="instantané JSON du registre")
    ap.add_argument("--ssl-log", help="ssl.log Zeek")
    ap.add_argument("--dns-log", help="dns.log Zeek")
    ap.add_argument("--pcap", help="PCAP (SNI lu par tls_metadata)")
    ap.add_argument("-p", "--politique", help="politique YAML (mcp_externes_autorises)")
    ap.add_argument("-l", "--log", help="alertes JSONL")
    args = ap.parse_args()
    registre = Registre.charger(args.registre)
    autorises = ()
    if args.politique:
        import yaml
        with open(args.politique, encoding="utf-8") as f:
            autorises = _autorises(yaml.safe_load(f))
    obs = observations_zeek(args.ssl_log, args.dns_log)
    if args.pcap:
        import tls_metadata
        obs += observations_tls_pcap(tls_metadata.analyser_tls(args.pcap))
    alertes = detecter(obs, registre, autorises)
    for a in alertes:
        ecrire_jsonl(a, args.log)
        print(f"{a['severite']:8} {a['client_ip']} -> {a['nom']} ({a['preuve']}) : "
              f"{', '.join(a['entrees_registre'][:3])}")
    print(f"{len(alertes)} alerte(s) ; registre {registre.meta.get('telecharge_le')}, "
          f"{registre.statistiques()}", file=sys.stderr)


if __name__ == "__main__":
    main()
