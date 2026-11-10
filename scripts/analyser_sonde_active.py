#!/usr/bin/env python3
"""
Synthèse de la démonstration M9.1 (scripts/demo_sonde_active.sh).

Tout est recalculé depuis les fichiers bruts du dossier de sortie : aucun
chiffre recopié à la main. Produit, en Markdown :
  1. par cible : ce que voit la sonde PASSIVE, puis la classe ACTIVE ;
  2. les balayages (avec et sans noms connus) ;
  3. les garde-fous vérifiés sur la capture et le journal ;
  4. les alertes passives provoquées par NOTRE sonde (score A : politique
     sans adresses_source ; score B : politique du dépôt).
Usage : python scripts/analyser_sonde_active.py mesures/m9.1
"""

import collections
import io
import json
import os
import sys
import tempfile
from contextlib import redirect_stdout, redirect_stderr
from datetime import datetime

RACINE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path[:0] = [os.path.join(RACINE, "analyzer")]
import yaml                         # noqa: E402
import zeek_parser as z             # noqa: E402
from politique import Politique     # noqa: E402

CONTROLES = {"172.20.10.41:6499": "port fermé", "172.20.10.99:6400": "adresse absente",
             "192.0.2.10:443": "HORS PLAGE (TEST-NET-1)"}


def jsonl(chemin):
    if not os.path.exists(chemin):
        return []
    return [json.loads(l) for l in open(chemin, encoding="utf-8") if l.strip()]


def vue_passive(d):
    """(ip, port) -> description de ce que la sonde passive a vu."""
    vue = collections.defaultdict(set)
    for a in jsonl(os.path.join(d, "alertes_passives.jsonl")):
        if a.get("serveur_ip"):
            vue[(a["serveur_ip"], int(a["serveur_port"]))].add(a["type"])
    for e in z.lire_http_log(os.path.join(d, "zeek/passif/ssl.log")):
        vue[(e["id.resp_h"], int(e["id.resp_p"]))].add(
            f"TLS seulement (nom {e.get('server_name') or '?'})")
    for e in z.lire_http_log(os.path.join(d, "zeek/passif/http.log")):
        cle = (e["id.resp_h"], int(e["id.resp_p"]))
        if not vue[cle]:
            vue[cle].add(f"HTTP {e.get('method')} {e.get('uri')} (aucune alerte MCP)")
    return vue


def requetes_par_cible(journal):
    c = collections.Counter(l["cible"] for l in journal if l.get("envoyee"))
    return c


def tableau_cibles(d):
    vue = vue_passive(d)
    res = jsonl(os.path.join(d, "resultats_actifs.jsonl"))
    req = requetes_par_cible(jsonl(os.path.join(d, "journal_sonde.jsonl")))
    print("| Cible | Rôle | Vue de la sonde PASSIVE | Classe ACTIVE | Preuve ou motif | Requêtes envoyées |")
    print("|---|---|---|---|---|---|")
    roles = {("172.20.10.41", 6400): "MCP en clair (SDK officiel)",
             ("172.20.10.43", 6402): "MCP HTTPS protégé (SDK officiel)",
             ("172.20.10.50", 8080): "service HTTP non MCP"}
    for r in res:
        cle = (r["ip"], r["port"])
        cible = f"{r['ip']}:{r['port']}"
        passif = ", ".join(sorted(vue.get(cle, []))) or "rien"
        if r["classe"] == "MCP_CONFIRME":
            motif = f"{r['preuve']['par']}, versions {r['preuve']['versions']}"
            if r.get("hote_utilise"):
                motif += f", Host « {r['hote_utilise']} » après 421"
        elif r["classe"] == "MCP_PROTEGE":
            m = r["metadonnees"]
            motif = (f"401 Bearer, métadonnées {m['chemin']}, resource {m['resource']}, "
                     f"serveurs d'autorisation {m['authorization_servers']}, "
                     f"resource concorde avec l'URL sondée : "
                     f"{'oui' if m.get('resource_concorde') else 'NON'}")
        else:
            motif = r.get("motif", "")
        role = roles.get(cle) or CONTROLES.get(cible, "?")
        print(f"| {cible} | {role} | {passif} | **{r['classe']}** | {motif} | {req.get(cible, 0)} |")


def tableau_balayage(d, nom, titre):
    res = jsonl(os.path.join(d, f"resultats_{nom}.jsonl"))
    journal = jsonl(os.path.join(d, f"journal_{nom}.jsonl"))
    if not res:
        return
    classes = collections.Counter(r["classe"] for r in res)
    t = [datetime.fromisoformat(l["ts_envoi"]) for l in journal if l.get("ts_envoi")]
    duree = (max(t) - min(t)).total_seconds() if t else 0
    print(f"\n{titre} : {len(res)} couples (adresse, port), {len(journal)} requêtes, "
          f"{duree:.0f} s du premier au dernier envoi. Classes : {dict(classes)}.\n")
    print("| Cible | Classe | Preuve ou motif |")
    print("|---|---|---|")
    for r in res:
        if r["classe"] != "INJOIGNABLE":
            motif = (r.get("preuve", {}).get("par") or r.get("motif", ""))
            if r.get("hote_utilise"):
                motif += f" (Host « {r['hote_utilise']} »)"
            print(f"| {r['ip']}:{r['port']} | **{r['classe']}** | {motif} |")


def garde_fous(d):
    j = jsonl(os.path.join(d, "journal_sonde.jsonl")) + \
        jsonl(os.path.join(d, "journal_balayage.jsonl")) + \
        jsonl(os.path.join(d, "journal_balayage_sans_noms.jsonl"))
    envoyees = [l for l in j if l.get("envoyee")]
    methodes = collections.Counter(str(l.get("methode_mcp") or l["methode_http"]) for l in envoyees)
    # Débit : écart minimal entre deux ENVOIS d'un même passage de la sonde.
    ecarts = []
    for nom in ("journal_sonde", "journal_balayage", "journal_balayage_sans_noms"):
        t = sorted(datetime.fromisoformat(l["ts_envoi"]) for l in
                   jsonl(os.path.join(d, f"{nom}.jsonl")) if l.get("ts_envoi"))
        ecarts += [(b - a).total_seconds() for a, b in zip(t, t[1:])]
    print(f"\n- Requêtes envoyées : {len(envoyees)} ; refusées par un garde-fou : "
          f"{sum(1 for l in j if l.get('envoyee') is False)}.")
    print(f"- Méthodes envoyées : {dict(methodes)} (jamais tools/call).")
    # Mesuré sur le fil (Zeek + notre paquet, champ auth_present), pour les
    # requêtes EN CLAIR seulement : celles en TLS ne sont pas lisibles.
    http = z.lire_http_log(os.path.join(d, "zeek/actif/http.log"))
    avec_auth = sum(1 for e in http if z._booleen(e.get("auth_present")))
    print(f"- Requêtes en clair de la sonde vues par Zeek : {len(http)}, dont "
          f"{avec_auth} avec un en-tête d'authentification (les requêtes TLS ne "
          f"sont pas lisibles ; le code n'en ajoute jamais).")
    print(f"- Écart minimal entre deux envois : {min(ecarts):.3f} s "
          f"(intervalle configuré : 1 s).")
    print(f"- Requêtes au plus vers une même cible dans un passage : "
          f"{max(requetes_par_cible(jsonl(os.path.join(d, 'journal_sonde.jsonl'))).values())}.")
    try:
        from scapy.all import rdpcap, IP
        paquets = rdpcap(os.path.join(d, "pcap/actif.pcap"))
        hors = sum(1 for p in paquets if IP in p and "192.0.2.10" in (p[IP].src, p[IP].dst))
        print(f"- Paquets échangés avec 192.0.2.10 (hors plage) dans la capture de la "
              f"sonde : {hors} sur {len(paquets)}.")
    except Exception as exc:          # scapy absent : le dire, pas inventer
        print(f"- Capture non relue ({type(exc).__name__}).")


def alertes_sur_sonde(d):
    """Sonde passive (Zeek) sur la capture de la sonde active, scores A et B."""
    http = os.path.join(d, "zeek/actif/http.log")
    pol_b = os.path.join(RACINE, "policy/mcp_autorises.yml")
    sans = yaml.safe_load(open(pol_b, encoding="utf-8"))
    sans["sonde_active"].pop("adresses_source", None)
    adresse = yaml.safe_load(open(pol_b, encoding="utf-8"))   # dépôt : journaux vides
    correle = yaml.safe_load(open(pol_b, encoding="utf-8"))
    correle["sonde_active"]["journaux"] = [
        os.path.join(d, f"{n}.jsonl") for n in
        ("journal_sonde", "journal_balayage", "journal_balayage_sans_noms")]
    print("\n| Politique | Alertes passives sur le trafic de NOTRE sonde | Requêtes écartées |")
    print("|---|---|---|")
    for nom, pol in (("A : aucun filtre", Politique(sans)),
                     ("adresse déclarée, sans journal (rien n'est écarté)", Politique(adresse)),
                     ("B : adresse + journal corrélé (port source, cible, instant)",
                      Politique(correle))):
        with tempfile.TemporaryDirectory() as tmp, redirect_stdout(io.StringIO()), \
                redirect_stderr(io.StringIO()):
            r = z.analyser_zeek_http(http, os.path.join(tmp, "a.jsonl"), politique=pol)
        c = collections.Counter(a["type"] for a in r["alertes"])
        print(f"| {nom} | {sum(c.values())} : {dict(c) or 'aucune'} | "
              f"{r.get('requetes_sonde_active_ecartees', 0)} |")


def main():
    d = sys.argv[1] if len(sys.argv) > 1 else "mesures/m9.1"
    print("## Cibles : vue passive puis classe active\n")
    tableau_cibles(d)
    print("\n## Balayages périodiques (un cycle, plage 172.20.10.40/29, ports 6400 à 6402)")
    tableau_balayage(d, "balayage", "Avec les noms déclarés dans la politique")
    tableau_balayage(d, "balayage_sans_noms", "Sans aucun nom connu")
    print("\n## Garde-fous vérifiés")
    garde_fous(d)
    print("\n## Sonde passive sur le trafic de la sonde active")
    alertes_sur_sonde(d)


if __name__ == "__main__":
    main()
