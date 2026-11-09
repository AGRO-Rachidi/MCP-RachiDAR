#!/usr/bin/env python3
"""
MCP-SENTINEL : FUSION des vues (M9.5).

POURQUOI. Depuis la mission 9, un même serveur MCP peut être vu par cinq
sources : sondes passives (PCAP, Zeek), journal de proxy, sonde active, agent
de poste (osquery), et nom public (SNI ou DNS contre le registre). Sans fusion,
le SOC reçoit cinq lignes pour un serveur, et ne sait pas lesquelles se
recoupent. Ici, un serveur = UN enregistrement, avec la liste des sources, la
preuve de chacune et un niveau de confiance.

Identité (règles écrites) :
  1. clé réseau (adresse, port) : sondes passives, proxy, sonde active, et
     serveur de poste qui écoute un port ;
  2. serveur stdio d'un poste : (adresse du poste, « stdio:<paquet> ») ; s'il
     existe sur le même poste un serveur du MÊME paquet qui écoute un port, ils
     sont fusionnés (instabilité d'identité constatée en M9.3) ;
  3. serveur public vu par son nom (SNI, DNS) : clé « nom:<hôte> », JAMAIS
     fusionnée par adresse : un hébergeur ou un CDN sert des milliers de services
     sur la même adresse et le même port 443 (erreur constatée au premier essai
     de la fusion, corrigée). L'adresse observée est un simple attribut. Une clé
     « nom: » ne rejoint un serveur réseau que si ce serveur porte déjà ce nom en
     alias (Host observé, ressource RFC 9728).

Confiance par source (tableau dans docs/FUSION.md) : haute quand le protocole
MCP lui-même est observé ou confirmé ; moyenne pour un indice fort mais non
spécifique ; faible pour un simple nom. La confiance globale est la plus haute
des sources ; « corroboré » signifie au moins deux sources INDÉPENDANTES.
"""

import argparse
import json
import os
import sys
from urllib.parse import urlsplit

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from mcp_common import ecrire_jsonl  # noqa: E402

RANG = {"faible": 1, "moyenne": 2, "haute": 3}
# Familles indépendantes : PCAP et Zeek lisent le MÊME fil, ils ne se
# corroborent pas l'un l'autre.
FAMILLE = {"passif": "reseau", "proxy": "proxy", "actif": "actif",
           "poste": "poste", "registre": "nom"}


def _jsonl(chemin):
    if not chemin or not os.path.exists(chemin):
        return []
    with open(chemin, encoding="utf-8") as f:
        return [json.loads(l) for l in f if l.strip()]


class Inventaire:
    def __init__(self):
        self.serveurs = {}          # clé -> enregistrement
        self.alias = {}             # clé secondaire -> clé principale

    def _cle(self, cle):
        while cle in self.alias:
            cle = self.alias[cle]
        return cle

    def _rec(self, cle, ip=None, port=None):
        cle = self._cle(cle)
        r = self.serveurs.setdefault(cle, {"cle": cle, "ip": ip, "port": port, "noms": set(),
                                           "sources": {}, "exposition": set(), "auth": set()})
        return r

    def ajouter(self, cle, source, confiance, preuve, ip=None, port=None, noms=(),
                exposition=None, auth=None, ts=None):
        r = self._rec(cle, ip, port)
        s = r["sources"].setdefault(source, {"confiance": confiance, "preuves": set(),
                                             "derniere_vue": ts})
        if RANG[confiance] > RANG[s["confiance"]]:
            s["confiance"] = confiance
        s["preuves"].add(preuve)
        if ts and (s["derniere_vue"] is None or str(ts) > str(s["derniere_vue"])):
            s["derniere_vue"] = ts
        r["noms"].update(n.lower() for n in noms if n)
        if exposition:
            r["exposition"].add(exposition)
        if auth:
            r["auth"].add(auth)
        return r

    def fusionner(self, secondaire, principale):
        """Rattache la clé secondaire à la principale (identité commune)."""
        a, b = self._cle(secondaire), self._cle(principale)
        if a == b or a not in self.serveurs:
            self.alias[a] = b
            return
        src = self.serveurs.pop(a)
        dst = self._rec(b, src["ip"], src["port"])
        for nom, s in src["sources"].items():
            d = dst["sources"].setdefault(nom, {"confiance": s["confiance"],
                                                "preuves": set(), "derniere_vue": s["derniere_vue"]})
            if RANG[s["confiance"]] > RANG[d["confiance"]]:
                d["confiance"] = s["confiance"]
            d["preuves"] |= s["preuves"]
        for k in ("noms", "exposition", "auth"):
            dst[k] |= src[k]
        dst["ip"] = dst["ip"] or src["ip"]
        if src.get("poste") and not dst.get("poste"):
            dst["poste"] = src["poste"]
        self.alias[a] = b

    # --- sources ----------------------------------------------------------------

    def passif(self, alertes, origine_defaut="passif"):
        """Alertes des sondes passives (PCAP, Zeek) ou du proxy : la requête MCP
        elle-même a été observée."""
        for a in alertes:
            ip, port = a.get("serveur_ip"), a.get("serveur_port")
            if not ip or port in (None, ""):
                continue
            source = "proxy" if str(a.get("origine", "")).startswith("proxy") else origine_defaut
            auth = None
            if a.get("type") == "AUTH_ABSENTE":
                auth = "absente"
            self.ajouter(f"{ip}:{port}", source, "haute", a.get("type", "?"), ip, int(port),
                         noms=[a.get("host")] if a.get("host") else (), exposition="reseau",
                         auth=auth, ts=a.get("timestamp"))

    def actif(self, resultats):
        conf = {"MCP_CONFIRME": "haute", "MCP_PROTEGE": "moyenne", "INDETERMINE": "faible"}
        for r in resultats:
            if r.get("classe") not in conf:
                continue          # NON_MCP, INJOIGNABLE, REFUSE : aucun serveur MCP
            noms = [r.get("hote_utilise")]
            res = (r.get("metadonnees") or {}).get("resource")
            if res:
                noms.append(urlsplit(res).hostname)
            auth = {"MCP_CONFIRME": "absente", "MCP_PROTEGE": "exigee"}.get(r["classe"])
            self.ajouter(f"{r['ip']}:{r['port']}", "actif", conf[r["classe"]], r["classe"],
                         r["ip"], int(r["port"]), noms=noms, exposition="reseau",
                         auth=auth, ts=r.get("ts"))

    def poste(self, evenements):
        par_poste_paquet = {}
        for e in evenements:
            if e.get("evenement") != "SERVEUR_POSTE_OBSERVE":
                continue
            ip, port = e.get("serveur_ip"), e.get("serveur_port")
            expo = "reseau" if e.get("expose_reseau") else "locale"
            r = self.ajouter(f"{ip}:{port}", "poste", "moyenne",
                             f"processus {e.get('paquet') or '?'} ({e.get('transport')})",
                             ip, port, exposition=expo, ts=e.get("timestamp"))
            r.setdefault("poste", e.get("poste"))
            if e.get("paquet"):
                par_poste_paquet.setdefault((ip, e["paquet"]), []).append(f"{ip}:{port}")
        # Règle 2 : même poste, même paquet -> un seul serveur (la clé réseau gagne).
        for cles in par_poste_paquet.values():
            reseau = [c for c in cles if not c.split(":", 1)[1].startswith("stdio:")]
            for c in cles:
                if reseau and c != reseau[0]:
                    self.fusionner(c, reseau[0])

    def registre(self, alertes):
        for a in alertes:
            if a.get("type") != "MCP_EXTERNE_UTILISE":
                continue
            conf = "moyenne" if a.get("preuve") == "sni" and a.get("nom_evocateur_mcp") else "faible"
            cle = f"nom:{a['nom']}"
            self.ajouter(cle, "registre", conf, f"{a.get('preuve')} {a['nom']}",
                         noms=[a["nom"]], exposition="externe", ts=a.get("timestamp"))
            if a.get("serveur_ip") and a.get("serveur_port"):
                r = self.serveurs[self._cle(cle)]
                r["ip"], r["port"] = a["serveur_ip"], int(a["serveur_port"])

    def relier_par_nom(self):
        """Règle 3 : une clé « nom:<hôte> » rejoint le serveur réseau qui porte
        déjà ce nom en alias (Host observé, ressource RFC 9728)."""
        for cle in [c for c in self.serveurs if c.startswith("nom:")]:
            nom = cle[4:]
            cible = next((c for c, r in self.serveurs.items()
                          if c != cle and not c.startswith("nom:") and nom in r["noms"]), None)
            if cible:
                self.fusionner(cle, cible)

    # --- sortie --------------------------------------------------------------------

    def enregistrements(self):
        out = []
        for r in self.serveurs.values():
            familles = {FAMILLE[s] for s in r["sources"]}
            meilleure = max((s["confiance"] for s in r["sources"].values()), key=RANG.get)
            out.append({
                "evenement": "SERVEUR_FUSIONNE", "cle": r["cle"], "serveur_ip": r["ip"],
                "serveur_port": r["port"], "poste": r.get("poste"),
                "noms": sorted(r["noms"]),
                "sources": {k: {"confiance": v["confiance"], "preuves": sorted(v["preuves"]),
                                "derniere_vue": v["derniere_vue"]}
                            for k, v in sorted(r["sources"].items())},
                "confiance": meilleure, "corrobore": len(familles) >= 2,
                "exposition": sorted(r["exposition"]),
                "authentification": ("contradictoire" if len(r["auth"]) > 1
                                     else next(iter(r["auth"]), "inconnue")),
            })
        return sorted(out, key=lambda x: (-RANG[x["confiance"]], x["cle"]))


def main():
    ap = argparse.ArgumentParser(description="Fusion des vues : un serveur, ses sources")
    ap.add_argument("--passif", action="append", default=[], help="alertes JSONL (PCAP, Zeek, proxy)")
    ap.add_argument("--actif", action="append", default=[], help="résultats JSONL de la sonde active")
    ap.add_argument("--poste", action="append", default=[], help="événements JSONL osquery_parser")
    ap.add_argument("--registre", action="append", default=[], help="alertes MCP_EXTERNE_UTILISE")
    ap.add_argument("-g", "--graphlog", help="événements SERVEUR_FUSIONNE (JSONL, Neo4j)")
    args = ap.parse_args()
    inv = Inventaire()
    for f in args.passif:
        inv.passif(_jsonl(f))
    for f in args.actif:
        inv.actif(_jsonl(f))
    for f in args.poste:
        inv.poste(_jsonl(f))
    for f in args.registre:
        inv.registre(_jsonl(f))
    inv.relier_par_nom()
    recs = inv.enregistrements()
    for r in recs:
        ecrire_jsonl(r, args.graphlog)
        print(f"{r['cle']:44} {r['confiance']:8} {'corroboré' if r['corrobore'] else 'source unique':13} "
              f"{','.join(r['sources'])} | expo {','.join(r['exposition'])} | auth {r['authentification']}")
    print(f"{len(recs)} serveur(s) après fusion", file=sys.stderr)


if __name__ == "__main__":
    main()
