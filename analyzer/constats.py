#!/usr/bin/env python3
"""
MCP-RachiDAR : des ÉVÉNEMENTS bruts aux CONSTATS (M9.7).

POURQUOI. Les sondes (PCAP, Zeek, proxy) lèvent un événement par requête
suspecte. Deux défauts en découlaient (constat d'AGRO, M9.7) :
  1. AUTH_ABSENTE partait même quand le serveur REFUSAIT la requête (401). Or le
     parcours d'autorisation MCP normal commence justement par une requête sans
     jeton qui reçoit 401 : chaque connexion légitime d'un client OAuth
     déclenchait une alerte.
  2. Plusieurs événements décrivaient le MÊME problème (AUTH_ABSENTE et
     INVENTAIRE_OUTILS_EXPOSE : « ce serveur répond à n'importe qui »), répétés à
     chaque requête.
Ce module ne change RIEN aux sondes (leurs événements bruts restent conservés
pour l'enquête, avec le PCAP). Il applique le PRINCIPE du superviseur et
regroupe : un CONSTAT par (cible, problème), avec ses preuves.

PRINCIPE (à appliquer à TOUS les types, docs/SEVERITE.md) :
  - faiblesse CONFIRMÉE du serveur (succès d'une requête qui aurait dû être
    refusée) : CONSTAT grave, rattaché au SERVEUR ;
  - intention malveillante évidente même REFUSÉE (Host piégé refusé,
    désynchronisation refusée) : ALERTE modérée, rattachée au CLIENT (poste
    source) ; le serveur est noté sain ;
  - comportement NORMAL du protocole (requête sans jeton refusée en 401) :
    aucune alerte (inventaire seulement).

Trois sorties : « constat » (serveur), « alerte_client », « inventaire » (INFO).
"""

import argparse
import hashlib
import json
import math
import os
import sys
from collections import Counter

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import noms_suspects
from mcp_common import ecrire_jsonl  # noqa: E402

RANG = {"INFO": 0, "BASSE": 1, "MOYENNE": 2, "HAUTE": 3, "CRITIQUE": 4}
REFUS_HTTP = {401, 403, 421}       # 421 : Host refusé par la protection anti-rebinding

# Problèmes : (catégorie, rattachement, libellé, cve). 9B.1 : la colonne cve est
# VIDE pour tout problème générique ; une CVE n'est posée que par le constat
# VERSION_VULNERABLE_CONNUE, quand le produit ET sa version sont identifiés.
PROBLEMES = {
    "ACCES_SANS_AUTH": ("constat", "serveur",
                        "Serveur MCP accessible sans authentification", None),
    "REBINDING_CONFIRME": ("constat", "serveur",
                           "Hôte usurpé accepté : rebinding DNS possible", None),
    "DESYNC_ACCEPTEE": ("constat", "serveur",
                        "Requête aux en-têtes contradictoires avec le corps acceptée", None),
    "OUTIL_INTERDIT_EXECUTE": ("constat", "serveur",
                               "Outil hors politique exécuté", None),
    "SERVEUR_NON_DECLARE": ("constat", "serveur",
                            "Serveur MCP absent de la politique (serveur fantôme)", None),
    "VERSION_OBSOLETE_ACCEPTEE": ("constat", "serveur",
                                  "Version de protocole hors politique acceptée", None),
    "SORTIE_NON_DECLAREE": ("constat", "serveur",
                            "Connexion sortante non déclarée du serveur MCP", None),
    "TENTATIVE_REBINDING": ("alerte_client", "client",
                            "Tentative de rebinding DNS (Host usurpé) refusée", None),
    "TENTATIVE_DESYNC": ("alerte_client", "client",
                         "Tentative de désynchronisation en-tête / corps refusée", None),
    "TENTATIVE_EVASION": ("alerte_client", "client",
                          "Échange qui cherche peut-être à échapper à la surveillance", None),
    "SURVEILLANCE_INTERROMPUE": ("constat", "serveur",
                                 "Période de trafic que la sonde n'a pas pu analyser", None),
    # L12 : seul un côté de l'échange est visible (routage asymétrique, miroir partiel).
    "ACCES_RESULTAT_NON_VU": ("constat", "serveur",
                              "Requête sans jeton dont la réponse n'a pas été vue", None),
    # H9 : une autorisation trop large couvre un second serveur, peut-être celui d'un autre.
    "AUTORISATION_PARTAGEE": ("constat", "serveur",
                              "Une même autorisation couvre plusieurs serveurs", None),
    "TENTATIVE_OUTIL_INTERDIT": ("alerte_client", "client",
                                 "Appel d'un outil hors politique refusé", None),
    "FREQUENCE_ANORMALE": ("alerte_client", "client",
                           "Rafale de requêtes MCP d'un même poste", None),
    "USAGE_MCP_EXTERNE": ("alerte_client", "client",
                          "Usage d'un serveur MCP public", None),
    "SERVEUR_PROTEGE": ("inventaire", "serveur",
                        "Serveur MCP qui exige une authentification", None),
    "AUTH_NON_CONCLUSIVE": ("inventaire", "serveur",
                            "Requête sans jeton au résultat non conclusif", None),
    "VERSION_OBSOLETE_REFUSEE": ("inventaire", "serveur",
                                 "Version hors politique tentée, refusée par le serveur", None),
    "IDENTITES_HOTE_MULTIPLES": ("inventaire", "serveur",
                                 "Serveur vu sous plusieurs noms d'hôte", None),
    "MCP_EXTERNE_INVENTAIRE": ("inventaire", "client",
                               "Domaine mixte du registre MCP vu par son nom", None),
    "OBSERVATION_TLS": ("inventaire", "serveur",
                        "Poignée de main TLS vers un serveur MCP probable", None),
    # 9B.5 : l'identité visible du serveur (nom et version annoncés, empreinte du
    # certificat, empreinte de la liste d'outils) a changé à la même adresse.
    "SERVEUR_REMPLACE": ("inventaire", "serveur",
                         "Autre identité de serveur à la même adresse (remplacement ou mise à jour)",
                         None),
    # 9B.1 : nom et version ANNONCÉS identifient un produit dont la version est
    # affectée par une vulnérabilité publique (extrait OSV versionné).
    "VERSION_VULNERABLE_CONNUE": ("constat", "serveur",
                                  "Version annoncée affectée par une vulnérabilité publique (OSV)",
                                  None),
}

# 9B.1 : CVE citées comme EXEMPLES DE LA CLASSE de faiblesse (description),
# jamais posées sur un constat générique (vérifiées : docs/REFERENCES.md).
EXEMPLES_CLASSE = {
    "ACCES_SANS_AUTH": "CVE-2025-49596 (MCP Inspector), CVE-2026-49257 (mcp-pinot)",
    "REBINDING_CONFIRME": "CVE-2025-66414 (SDK MCP TypeScript)",
    "TENTATIVE_REBINDING": "CVE-2025-66414 (SDK MCP TypeScript)",
}

# Gravité de l'accès sans authentification selon la PIRE preuve (consigne :
# tools/call accepté > tools/list accepté > initialize accepté).
GRAVITE_ACCES = [("tools/call", "CRITIQUE"), ("tools/list", "HAUTE")]


def _traite_par_mcp(e):
    """ERREUR avec un code 2xx : réponse JSON-RPC d'erreur, la couche MCP a donc
    TRAITÉ la requête (aucune barrière d'authentification avant elle)."""
    try:
        return 200 <= int(e.get("code_http")) < 300
    except (TypeError, ValueError):
        return False


def _apres_barrieres(e):
    """400 ou 422 : requête refusée pour son CONTENU, donc APRÈS les barrières
    d'authentification et de Host. Vérifié pour le SDK Python officiel 2.3.0
    (le contrôle du jeton enveloppe le point MCP ; mesuré en M9.1 : 401 avant
    421 avant la validation du corps). NON VÉRIFIÉ pour les autres
    implémentations : preuve plus faible qu'un succès, d'où la sévérité BASSE."""
    try:
        return int(e.get("code_http")) in (400, 422)
    except (TypeError, ValueError):
        return False


def _refus_auth(e):
    """Refus d'AUTHENTIFICATION seulement (401/403). Un 421 (Host refusé) ne dit
    rien de l'authentification : le serveur a écarté le Host avant le jeton."""
    try:
        code = int(e.get("code_http"))
    except (TypeError, ValueError):
        code = None
    return e.get("resultat") == "REFUS_AUTH" or code in (401, 403)


def _refus(e):
    try:
        code = int(e.get("code_http"))
    except (TypeError, ValueError):
        code = None
    return e.get("resultat") == "REFUS_AUTH" or code in REFUS_HTTP


def classer(e):
    """(problème, sévérité, justification) d'un événement brut, ou None s'il ne
    produit rien. C'est la table du PRINCIPE, case par case."""
    t, r = e.get("type"), e.get("resultat") or "INCONNU"
    if t in ("AUTH_ABSENTE", "INVENTAIRE_OUTILS_EXPOSE"):
        if r == "ACCEPTE":
            return "ACCES_SANS_AUTH", None, "succès d'une requête sans jeton"
        if e.get("_host_refuse") and str(e.get("code_http")) == "403":
            # 9B.4 (mesuré) : les SDK TypeScript officiels v1 et v2 refusent un
            # Host inconnu par 403 AVANT toute question de jeton, même sur un
            # serveur OUVERT. Un 403 sur une requête qui est aussi une tentative
            # de rebinding ne prouve donc PAS une authentification. Un 401, lui,
            # reste une preuve (le SDK Python vérifie le jeton avant le Host).
            return "AUTH_NON_CONCLUSIVE", "INFO", ("403 sur une requête au Host usurpé : refus "
                                                   "du Host, pas du jeton")
        if _refus_auth(e):
            return "SERVEUR_PROTEGE", "INFO", "401/403 : comportement normal (parcours OAuth)"
        if r == "ERREUR" and _traite_par_mcp(e):
            return "ACCES_SANS_AUTH", "BASSE", ("erreur JSON-RPC : requête sans jeton TRAITÉE par "
                                               "la couche MCP, sans barrière d'authentification")
        if r == "ERREUR" and _apres_barrieres(e):
            return "ACCES_SANS_AUTH", "BASSE", ("400 sans jeton : refus du CONTENU, après l'étape "
                                               "d'authentification (vérifié : SDK Python et TypeScript, 9B.4)")
        if r == "INCONNU" and e.get("methode") in ("tools/call", "tools/list"):
            # Pentest L12 : ne pas avoir VU la réponse n'est pas une bonne nouvelle. Avant,
            # ce cas était rangé dans l'inventaire, que la ligne de commande ne montre pas.
            return "ACCES_RESULTAT_NON_VU", "MOYENNE", ("réponse absente de la capture : le serveur "
                                                        "a peut-être répondu sans jeton")
        # 404, 405, 500... : aucune preuve que la couche MCP a été atteinte.
        return "AUTH_NON_CONCLUSIVE", "INFO", f"résultat {r} : ni succès ni refus d'authentification"
    if t == "REBINDING_DNS":
        if e.get("refusee_par_proxy") or _refus(e):
            # 9B.7 : le poste est le plus souvent VICTIME (page web piégée ouverte dans
            # un navigateur), pas l'attaquant : formulation demandée par le superviseur.
            return "TENTATIVE_REBINDING", "MOYENNE", ("Host usurpé refusé : serveur sain ; poste à vérifier, "
                                                     "souvent victime d'une page piégée")
        if r == "ACCEPTE" or (r == "ERREUR" and _traite_par_mcp(e)):
            return "REBINDING_CONFIRME", "HAUTE", "Host usurpé accepté par le serveur"
        if r == "ERREUR" and _apres_barrieres(e):
            return "REBINDING_CONFIRME", "MOYENNE", ("Host usurpé franchi (400 : refus du contenu "
                                                     "après le contrôle du Host, vérifié : SDK Python et TypeScript, 9B.4)")
        return "TENTATIVE_REBINDING", "MOYENNE", f"Host usurpé, résultat {r} non conclusif pour le serveur"
    if t == "REBINDING_SNI":
        # 9B.6 : nom TLS de l'attaquant vers un serveur déclaré. En HTTPS, le
        # navigateur refuse le certificat (nom légitime) : serveur sain.
        return "TENTATIVE_REBINDING", "MOYENNE", ("nom TLS inconnu vers un serveur déclaré (HTTPS) : "
                                                  "serveur sain ; poste à vérifier, souvent "
                                                  "victime d'une page piégée")
    if t == "DESYNC_EN_TETE_CORPS":
        if r == "ACCEPTE" or (r == "ERREUR" and _traite_par_mcp(e)):
            return "DESYNC_ACCEPTEE", "HAUTE", "le serveur a traité une requête contradictoire"
        # 9B.7 : hors rebinding, une page web ne peut pas envoyer les en-têtes Mcp-*
        # vers un autre site sans l'accord du serveur (CORS, spécification Fetch) :
        # la cause la plus probable est un outil ou un client défectueux.
        return "TENTATIVE_DESYNC", "MOYENNE", ("requête contradictoire refusée : poste à vérifier "
                                               "(outil ou client défectueux, ou page piégée passée "
                                               "par un rebinding)")
    if t == "OUTIL_NON_AUTORISE":
        if r == "ACCEPTE":
            return "OUTIL_INTERDIT_EXECUTE", "HAUTE", "outil hors politique exécuté"
        # Appeler un outil non déclaré n'est pas en soi malveillant (politique
        # incomplète, client mal configuré) : alerte basse sur le client.
        if r == "INCONNU":                                  # L12
            return "TENTATIVE_OUTIL_INTERDIT", "MOYENNE", ("outil hors politique demandé, réponse non "
                                                           "vue : il a peut-être été exécuté")
        return "TENTATIVE_OUTIL_INTERDIT", "BASSE", "outil hors politique refusé"
    if t == "SERVEUR_NON_DECLARE":
        return ("SERVEUR_NON_DECLARE", "HAUTE" if r == "ACCEPTE" else "MOYENNE",
                "serveur absent de la politique" + ("" if r == "ACCEPTE" else ", jamais vu servir"))
    if t == "VERSION_PROTOCOLE_OBSOLETE":
        if r == "ACCEPTE":
            return "VERSION_OBSOLETE_ACCEPTEE", "MOYENNE", "version hors politique servie"
        return "VERSION_OBSOLETE_REFUSEE", "INFO", "version hors politique refusée : serveur sain"
    if t == "FENETRE_NON_ANALYSEE":
        return "SURVEILLANCE_INTERROMPUE", "HAUTE", str(e.get("detail") or "")[:300]
    if t == "EVASION_SUSPECTE":
        return "TENTATIVE_EVASION", "MOYENNE", str(e.get("detail") or "échange illisible")[:300]
    if t == "FREQUENCE_ANORMALE":
        return "FREQUENCE_ANORMALE", "MOYENNE", "comportement du poste client"
    if t == "HOTES_MULTIPLES":
        return "IDENTITES_HOTE_MULTIPLES", "INFO", "indice ; rattaché au constat de rebinding s'il existe"
    if t == "CONNECTIVITE_SORTANTE_NON_DECLAREE":
        return "SORTIE_NON_DECLAREE", "HAUTE", "fait réseau initié par le serveur"
    if t == "MCP_EXTERNE_UTILISE":
        return "USAGE_MCP_EXTERNE", e.get("severite", "BASSE"), "usage d'un service MCP public"
    if t == "MCP_EXTERNE_INVENTAIRE":
        return "MCP_EXTERNE_INVENTAIRE", "INFO", "nom seul d'un domaine mixte"
    if t == "MCP_TLS_OBSERVE":
        return "OBSERVATION_TLS", "INFO", "métadonnées TLS"
    return None


def _serveur(e):
    if e.get("serveur_ip"):
        return f"{e['serveur_ip']}:{e.get('serveur_port')}"
    return e.get("nom")              # serveur public vu par son nom


# Champs qui servent de clé, de tri ou d'affichage : un texte, ou rien.
_CHAMPS_TEXTE = ("type", "evenement", "timestamp", "resultat", "severite", "methode", "serveur_ip",
                 "client_ip", "nom", "version", "empreinte_outils", "empreinte_certificat")
_CHAMPS_PORT = ("serveur_port", "client_port", "code_http")


def _propres(evenements):
    """Événements relus d'un journal, aux types sûrs (fuzzing du 2026-12-11).

    Un journal peut être altéré (disque plein, ancienne version, main malveillante) : une
    liste là où l'on attend une adresse faisait planter les constats, donc le tableau de
    bord ENTIER. On ramène ces champs à un texte, sans rien perdre ni inventer."""
    sortie = []
    for e in evenements:
        if not isinstance(e, dict):
            continue
        corrections = {k: str(e[k])[:500] for k in _CHAMPS_TEXTE
                       if e.get(k) is not None and not isinstance(e[k], str)}
        corrections.update({k: str(e[k])[:20] for k in _CHAMPS_PORT
                            if not isinstance(e.get(k), (str, int, float, type(None)))})
        # « 1e999 » est lu comme un infini par json : int() échouerait plus loin.
        corrections.update({k: None for k in _CHAMPS_PORT if isinstance(e.get(k), float)
                            and not math.isfinite(e[k])})
        if e.get("severite") is not None and str(e["severite"]) not in RANG:
            corrections["severite"] = "MOYENNE"
        sortie.append({**e, **corrections} if corrections else e)
    return sortie


COMPOSANTES_IDENTITE = ("nom", "version", "empreinte_certificat", "empreinte_outils")


def _epoques(graphe):
    """9B.5 : chronologie des IDENTITÉS de chaque serveur (adresse:port).

    Une époque s'ouvre quand une composante VISIBLE de l'identité prend une
    valeur différente de celle déjà vue (deux composantes jamais vues ensemble ne
    se contredisent pas). Renvoie {serveur: (époques, connexions)} : époques =
    [{"debut": horodatage, "valeurs": {...}}] ; connexions = {(poste, port
    source): numéro d'époque}, pour rattacher une requête à l'identité vue sur
    SA connexion plutôt qu'à l'heure seule."""
    obs = {}
    for g in graphe:
        if g.get("evenement") != "IDENTITE_SERVEUR":
            continue
        vals = {k: str(g[k]) for k in COMPOSANTES_IDENTITE if g.get(k)}
        if vals:
            obs.setdefault(_serveur(g), []).append(
                (str(g.get("timestamp") or ""), (g.get("client_ip"), str(g.get("client_port"))), vals))
    res = {}
    for srv, liste in obs.items():
        liste.sort(key=lambda x: x[0])
        epoques, connexions = [{"debut": liste[0][0], "valeurs": {}}], {}
        for ts, conn, vals in liste:
            courant = epoques[-1]["valeurs"]
            if any(k in courant and courant[k] != v for k, v in vals.items()):
                epoques.append({"debut": ts, "valeurs": {}})
                courant = epoques[-1]["valeurs"]
            courant.update(vals)
            connexions[conn] = len(epoques) - 1
        res[srv] = (epoques, connexions)
    return res


def _epoque(e, ep):
    """Numéro d'époque d'identité d'un événement, ou None si son serveur n'a
    qu'une identité (cas général : clé et identifiant du constat inchangés)."""
    srv = _serveur(e)
    if srv not in ep or len(ep[srv][0]) < 2:
        return None
    epoques, connexions = ep[srv]
    conn = (e.get("client_ip"), str(e.get("client_port")))
    if conn in connexions:
        return connexions[conn]
    ts, n = str(e.get("timestamp") or ""), 0
    for i, x in enumerate(epoques):
        if x["debut"] <= ts:
            n = i
    return n


def _decrire(valeurs):
    v = valeurs or {}
    nom = " ".join(x for x in (v.get("nom"), v.get("version")) if x)
    autres = [f"{k}={v[k]}" for k in ("empreinte_certificat", "empreinte_outils") if v.get(k)]
    return ", ".join(([nom] if nom else []) + autres) or "inconnue"


def construire(evenements, graphe=(), base_vuln="defaut"):
    """Regroupe les événements bruts en constats, alertes client et inventaire.

    base_vuln : extrait OSV (versions_vulnerables.charger) ; « defaut » charge
    datasets/osv-mcp/extrait.json.gz s'il existe ; None désactive 9B.1."""
    if base_vuln == "defaut":
        import versions_vulnerables as vv
        base_vuln = vv.charger()
    evenements, graphe = _propres(evenements), _propres(graphe)
    ep = _epoques(graphe)
    outils = {}                      # (serveur, époque) -> {"listes": set, "appeles": set}
    for g in graphe:
        if g.get("evenement") not in ("OUTIL_EXPOSE", "OUTIL_INVOQUE"):
            continue
        o = outils.setdefault((_serveur(g), _epoque(g, ep)), {"listes": set(), "appeles": set()})
        # Le NOM de l'outil seulement : jamais ses arguments (minimisation).
        # M10 (audit, constat 9) : nom ramené à un texte borné ; une valeur d'un autre type
        # écrite par une ancienne version des sondes faisait planter les constats.
        nom = g.get("outil")
        o["listes" if g["evenement"] == "OUTIL_EXPOSE" else "appeles"].add(
            None if nom is None else (nom if isinstance(nom, str) else str(nom))[:200])

    # 9B.4 : une requête sans jeton qui est AUSSI une tentative de rebinding
    # (même poste, port source, serveur et instant) est marquée, sur une COPIE :
    # son éventuel 403 vient du contrôle du Host, pas d'une authentification.
    cle = lambda x: (x.get("client_ip"), x.get("client_port"), x.get("serveur_ip"),
                     x.get("serveur_port"), x.get("timestamp"))
    rebinding = {cle(x) for x in evenements if x.get("type") == "REBINDING_DNS"}
    evenements = [dict(x, _host_refuse=True)
                  if x.get("type") in ("AUTH_ABSENTE", "INVENTAIRE_OUTILS_EXPOSE") and cle(x) in rebinding
                  else x for x in evenements]

    groupes = {}
    for e in evenements:
        c = classer(e)
        if c is None:
            continue
        probleme, sev, pourquoi = c
        categorie, rattachement, libelle, cve = PROBLEMES[probleme]
        serveur = _serveur(e)
        client = e.get("client_ip")
        cible = serveur if rattachement == "serveur" else client
        # 9B.5 : l'époque d'identité ne sépare que les constats d'un SERVEUR dont
        # l'identité a changé ; une alerte client reste rattachée au poste.
        epo = _epoque(e, ep) if rattachement == "serveur" else None
        cle = (categorie, probleme, cible, epo)
        g = groupes.setdefault(cle, {
            "categorie": categorie, "probleme": probleme, "libelle": libelle, "cve": cve,
            "rattachement": rattachement, "cible": cible, "epoque": epo,
            "serveurs": set(), "appelants": set(),
            "methodes": Counter(), "types_bruts": Counter(), "severite": "INFO",
            "premiere": None, "derniere": None, "nb_evenements": 0, "preuves": [],
            "justifications": set(),
        })
        if probleme == "ACCES_SANS_AUTH" and sev is None:
            # Pire preuve observée : tools/call > tools/list > autre méthode.
            m = e.get("methode") or ""
            sev = next((s for meth, s in GRAVITE_ACCES if m == meth), "MOYENNE")
            if e.get("type") == "INVENTAIRE_OUTILS_EXPOSE":
                sev = max(sev, "HAUTE", key=RANG.get)
        if sev not in RANG:
            # Sévérité absente d'un journal altéré (fuzzing du 2026-12-11) : le constat reste
            # visible, sans être gonflé.
            sev = "MOYENNE"
        if e.get("connexion_confirmee") is False and RANG[sev] > RANG["MOYENNE"]:
            # Audit, constat 13 : trafic vu d'un seul côté, qui peut être forgé.
            sev = "MOYENNE"
            pourquoi += " ; connexion vue d'un seul côté (non confirmée)"
        if RANG[sev] > RANG[g["severite"]]:
            g["severite"] = sev
        g["nb_evenements"] += 1
        g["types_bruts"][e.get("type")] += 1
        g["justifications"].add(pourquoi)
        if e.get("imite_outil") and len(g["justifications"]) < 30:
            g["justifications"].add(noms_suspects.remarque(str(e.get("outil"))[:200], str(e["imite_outil"])[:200]))
        if serveur:
            g["serveurs"].add(serveur)
        if client:
            g["appelants"].add(client)
        if e.get("methode"):
            g["methodes"][f"{e['methode']} ({e.get('resultat')})"] += 1
        ts = e.get("timestamp")
        if ts and (g["premiere"] is None or str(ts) < str(g["premiere"])):
            g["premiere"] = ts
        if ts and (g["derniere"] is None or str(ts) > str(g["derniere"])):
            g["derniere"] = ts
        if len(g["preuves"]) < 20:   # échantillon ; le détail reste dans le journal brut
            g["preuves"].append({k: e.get(k) for k in ("timestamp", "type", "methode", "resultat",
                                                       "code_http", "client_ip", "client_port")})

    # Paire redondante : un indice HOTES_MULTIPLES devient une PREUVE du constat
    # (ou de l'alerte) de rebinding du même serveur, au lieu d'une ligne à part.
    rebinding = {(g["cible"], g["epoque"]): g for k, g in groupes.items() if k[1] == "REBINDING_CONFIRME"}
    tentatives = {s: g for k, g in groupes.items() if k[1] == "TENTATIVE_REBINDING"
                  for s in g["serveurs"]}
    for cle in [k for k in groupes if k[1] == "IDENTITES_HOTE_MULTIPLES"]:
        g = groupes[cle]
        cible = rebinding.get((g["cible"], g["epoque"])) or tentatives.get(g["cible"])
        if cible:
            cible["types_bruts"]["HOTES_MULTIPLES"] += g["nb_evenements"]
            cible["nb_evenements"] += g["nb_evenements"]
            del groupes[cle]

    # Un serveur n'est PROTÉGÉ que si AUCUNE requête sans jeton n'y a réussi.
    # Sinon l'entrée d'inventaire disparaît au profit du constat, qui garde la
    # trace des refus (cas réel M9.6 : 401 sur server/discover, initialize et
    # tools/list acceptés sans jeton).
    acces = {(g["cible"], g["epoque"]): g for k, g in groupes.items() if k[1] == "ACCES_SANS_AUTH"}
    for cle in [k for k in groupes if k[1] == "SERVEUR_PROTEGE" and (k[2], k[3]) in acces]:
        g = groupes.pop(cle)
        a = acces[(cle[2], cle[3])]
        a["justifications"].add(f"{g['nb_evenements']} requête(s) sans jeton refusée(s) (401/403) "
                                "sur ce serveur, d'autres acceptées : protection partielle")
        a["types_bruts"].update(g["types_bruts"])
        a["nb_evenements"] += g["nb_evenements"]

    # L12 : l'accès sans jeton est PROUVÉ par une autre requête : le doute n'apporte rien.
    for cle in [k for k in groupes if k[1] == "ACCES_RESULTAT_NON_VU" and (k[2], k[3]) in acces]:
        g, a = groupes.pop(cle), acces[(cle[2], cle[3])]
        a["types_bruts"].update(g["types_bruts"])
        a["nb_evenements"] += g["nb_evenements"]

    # 9B.1 : version vulnérable CONNUE. Pour chaque époque d'identité d'un
    # serveur où un nom ET une version sont annoncés : produit identifié de façon
    # générique (aucune règle propre à un produit), puis fiches OSV qui touchent
    # cette version. Seul cas où une CVE est posée sur un constat.
    if base_vuln:
        import versions_vulnerables as vv
        for srv, (epoques, _c) in ep.items():
            for i, epoque in enumerate(epoques):
                v = epoque["valeurs"]
                produit = vv.identifier_produit(v.get("nom"), base_vuln)
                if not produit or not v.get("version"):
                    continue
                touches = vv.vulnerabilites(produit[0], produit[1], v["version"], base_vuln)
                if not touches:
                    continue
                epo = i if len(epoques) > 1 else None
                ids = sorted({f["id"] for f, _m in touches})
                cves = sorted({a for f, _m in touches for a in f["alias"] if a.startswith("CVE-")})
                sev = max((vv.severite(f) for f, _m in touches), key=RANG.get)
                approche = any(m == "approche" for _f, m in touches)
                categorie, rattachement, libelle, _cve = PROBLEMES["VERSION_VULNERABLE_CONNUE"]
                groupes[("constat", "VERSION_VULNERABLE_CONNUE", srv, epo)] = {
                    "categorie": categorie, "probleme": "VERSION_VULNERABLE_CONNUE",
                    "libelle": libelle, "cve": ", ".join(cves) or None,
                    "rattachement": rattachement, "cible": srv, "epoque": epo,
                    "serveurs": {srv}, "appelants": set(), "methodes": Counter(),
                    "types_bruts": Counter(), "severite": sev, "premiere": epoque["debut"],
                    "derniere": epoque["debut"], "nb_evenements": 0, "preuves": [],
                    "vulnerabilites": [{"id": f["id"], "alias": f["alias"], "source": f["source"],
                                        "licence": f["licence"], "resume": f["resume"],
                                        "comparaison": m} for f, m in touches],
                    "justifications": {
                        f"version ANNONCÉE {v['version']} de {produit[0]}:{produit[1]} (identité "
                        f"déclarative, non vérifiée par le protocole) affectée par {', '.join(ids)}"
                        + (" ; comparaison de versions APPROCHÉE" if approche else "")}}

    # H9 : une entrée sans port (ou reconnue par un nom, que le client écrit) peut abriter le
    # serveur d'un autre : il hérite de la confiance ET de la liste d'outils autorisés.
    couverts = {}
    for g in graphe:
        if g.get("evenement") == "SERVEUR_OBSERVE" and g.get("reconnu_par") in ("nom", "adresse seule"):
            c = couverts.setdefault((str(g.get("entree"))[:200], g["reconnu_par"]), {})
            ts = str(g.get("timestamp") or "")
            avant = c.get(_serveur(g), (ts, ts))
            c[_serveur(g)] = (min(avant[0], ts), max(avant[1], ts))
    for (entree, par), serveurs in couverts.items():
        if len(serveurs) < 2:
            continue
        categorie, rattachement, libelle, cve = PROBLEMES["AUTORISATION_PARTAGEE"]
        for srv, (debut, fin) in serveurs.items():
            autres = sorted(str(s) for s in serveurs if s != srv)
            raison = ("l'entrée n'a pas de port" if par == "adresse seule"
                      else "l'entrée n'a pas d'adresse, et un nom s'imite")
            groupes[(categorie, "AUTORISATION_PARTAGEE", srv, entree)] = {
                "categorie": categorie, "probleme": "AUTORISATION_PARTAGEE", "libelle": libelle,
                "cve": cve, "rattachement": rattachement, "cible": srv, "epoque": None,
                "serveurs": {srv}, "appelants": set(), "methodes": Counter(),
                "types_bruts": Counter(), "severite": "MOYENNE", "premiere": debut, "derniere": fin,
                "nb_evenements": 0, "preuves": [],
                "justifications": {f"reconnu comme « {entree} » par {par} ({raison}) ; cette "
                                   f"autorisation couvre aussi {', '.join(autres[:5])}"
                                   + (f" et {len(autres) - 5} autre(s)" if len(autres) > 5 else "")}}

    # 9B.5 : une entrée d'inventaire par changement d'identité à une adresse.
    # Pentest L11 : sur un serveur DÉCLARÉ, c'est un constat affiché. La politique fait
    # confiance à une ADRESSE ; si un autre logiciel y répond, cette confiance est à revoir.
    declares = {_serveur(g) for g in graphe
                if g.get("evenement") == "SERVEUR_OBSERVE" and g.get("declare") is True}
    for srv, (epoques, _c) in ep.items():
        for i in range(1, len(epoques)):
            categorie, rattachement, libelle, cve = PROBLEMES["SERVEUR_REMPLACE"]
            declare = srv in declares
            if declare:
                categorie = "constat"
            groupes[(categorie, "SERVEUR_REMPLACE", srv, i)] = {
                "categorie": categorie, "probleme": "SERVEUR_REMPLACE", "libelle": libelle,
                "cve": cve, "rattachement": rattachement, "cible": srv, "epoque": i,
                "serveurs": {srv}, "appelants": set(), "methodes": Counter(),
                "types_bruts": Counter(), "severite": "MOYENNE" if declare else "INFO",
                "premiere": epoques[i]["debut"],
                "derniere": epoques[i]["debut"], "nb_evenements": 0, "preuves": [],
                "justifications": {f"identité « {_decrire(epoques[i - 1]['valeurs'])} » puis "
                                   f"« {_decrire(epoques[i]['valeurs'])} »"}}

    sortie = []
    for g in groupes.values():
        cible, epo = g["cible"], g["epoque"]
        o = {"listes": set(), "appeles": set()}
        for s in g["serveurs"]:
            for k in o:
                o[k] |= outils.get((s, epo), {}).get(k, set())
        # Identifiant INCHANGÉ pour un serveur à identité unique (cas général) ;
        # l'époque n'entre dans l'empreinte que si l'identité a changé.
        base = f"{g['categorie']}|{g['probleme']}|{cible}" + (f"|{epo}" if epo is not None else "")
        ident = hashlib.sha256(base.encode()).hexdigest()[:16]
        identite = None
        if g["rattachement"] == "serveur" and cible in ep:
            identite = ep[cible][0][epo if epo is not None else 0]["valeurs"]
        # H11 : caractères trompeurs dans un nom d'outil (alphabets mélangés, invisibles).
        imites = {j for j in g["justifications"] if j.startswith("ATTENTION, l'outil")}
        for nom in sorted(x for x in o["listes"] | o["appeles"] if x)[:200]:
            r = noms_suspects.remarque(nom)
            if r and g["categorie"] != "inventaire" and not any(f"« {nom} »" in j for j in imites):
                g["justifications"].add(r)
        sortie.append({
            "id": ident,
            # L11 : même identifiant quelle que soit l'identité annoncée. Sert au SIEM : une
            # identité est déclarative, la changer ne doit pas CLORE un constat ouvert.
            "id_stable": hashlib.sha256(
                f"{g['categorie']}|{g['probleme']}|{cible}".encode()).hexdigest()[:16],
            "source": "mcp-rachidar", "categorie": g["categorie"],
            "probleme": g["probleme"], "libelle": g["libelle"], "cve": g["cve"],
            "severite": g["severite"], "rattachement": g["rattachement"], "cible": cible,
            "serveurs": sorted(g["serveurs"]), "appelants": sorted(g["appelants"]),
            "outils_listes": sorted(x for x in o["listes"] if x),
            "outils_appeles": sorted(x for x in o["appeles"] if x),
            "methodes": dict(g["methodes"]), "evenements_bruts": dict(g["types_bruts"]),
            "nb_evenements": g["nb_evenements"], "premiere": g["premiere"],
            "derniere": g["derniere"], "justification": sorted(g["justifications"]),
            "preuves": g["preuves"], "identite": identite,
            # 9B.1 : CVE de produit citées seulement comme exemples de la classe.
            "exemple_de_la_classe": EXEMPLES_CLASSE.get(g["probleme"]),
            "vulnerabilites": g.get("vulnerabilites"),
        })
    ordre = {"constat": 0, "alerte_client": 1, "inventaire": 2}
    sortie.sort(key=lambda x: (ordre[x["categorie"]], -RANG[x["severite"]], str(x["cible"])))
    return sortie


def _jsonl(chemin):
    if not chemin or not os.path.exists(chemin):
        return []
    with open(chemin, encoding="utf-8") as f:
        return [json.loads(l) for l in f if l.strip()]


def main():
    ap = argparse.ArgumentParser(description="Événements bruts -> constats (M9.7)")
    ap.add_argument("evenements", nargs="+", help="journaux JSONL d'événements bruts (alertes des sondes)")
    ap.add_argument("-g", "--graphe", action="append", default=[], help="événements de graphe (outils)")
    ap.add_argument("-o", "--sortie", help="constats JSONL")
    args = ap.parse_args()
    ev = [e for f in args.evenements for e in _jsonl(f)]
    gr = [e for f in args.graphe for e in _jsonl(f)]
    res = construire(ev, gr)
    for c in res:
        ecrire_jsonl(c, args.sortie)
        if c["categorie"] != "inventaire":
            print(f"{c['categorie']:14} {c['severite']:8} {c['probleme']:26} {c['cible']} "
                  f"({c['nb_evenements']} événements)")
    n = Counter(c["categorie"] for c in res)
    print(f"{len(ev)} événements bruts -> {n['constat']} constat(s), {n['alerte_client']} "
          f"alerte(s) client, {n['inventaire']} entrée(s) d'inventaire", file=sys.stderr)


if __name__ == "__main__":
    main()
