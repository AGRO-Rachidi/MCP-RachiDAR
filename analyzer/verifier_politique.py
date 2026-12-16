#!/usr/bin/env python3
"""MCP-RachiDAR : vérificateur de politique (audit d'expérience utilisateur du 2026-12-10).

Pourquoi : une faute de frappe (« serveur: » au lieu de « serveurs: ») était acceptée en
silence. L'outil tournait sans la règle que l'utilisateur croyait avoir écrite : c'est pire
qu'une erreur. Chaque message dit CE QUI ne va pas et COMMENT le corriger.

Usage : python analyzer/verifier_politique.py policy/ma_politique.yml
Code de sortie : 0 si aucune erreur (les conseils ne comptent pas), 1 sinon.
"""

import difflib
import ipaddress
import os
import re
import sys

import yaml

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import noms_suspects                      # noqa: E402

# Suffixes tenus par le public : les déclarer « internes » éteindrait la règle (H3).
SUFFIXES_PUBLICS = {"com", "net", "org", "io", "ai", "dev", "app", "cloud", "fr", "bj", "eu", "co", "info", "me",
                    "co.uk", "com.br", "github.io", "herokuapp.com", "vercel.app", "ngrok.io", "ngrok-free.app",
                    "trycloudflare.com", "workers.dev", "pages.dev"}

CLES = {"versions_protocole_autorisees", "domaines_internes", "noms_courts_internes", "frequence",
        "serveurs", "mcp_externes_autorises", "sonde_active", "delais", "conservation"}
CLES_SERVEUR = {"nom", "noms_dns", "ip", "port", "responsable", "outils_autorises",
                "sorties_autorisees"}
CLES_SORTIE = {"ip", "hote", "port"}
CLES_FREQUENCE = {"fenetre_secondes", "seuil_appels"}
CLES_CONSERVATION = {"archives_jours"}
CLES_DELAIS = {"fenetre_glissante_secondes", "cloture_constat_secondes"}
CLES_SONDE = {"actif", "plages_autorisees", "adresses_source", "journaux", "ports_exclus", "chemins",
              "fenetre_correlation_secondes", "intervalle_min_secondes", "requetes_max_par_cible",
              "delai_secondes", "ports_balayage", "adresses_max_balayage"}
LISTES = ("versions_protocole_autorisees", "domaines_internes", "serveurs", "mcp_externes_autorises")


def _port_valide(v):
    return isinstance(v, int) and not isinstance(v, bool) and 1 <= v <= 65535


def _ip_valide(v):
    try:
        ipaddress.ip_address(str(v))
        return True
    except ValueError:
        return False


def _liste(v):
    """v si c'est une liste, sinon [] (l'erreur de type a déjà été dite à la personne)."""
    return v if isinstance(v, list) else []


def _positif(v):
    return isinstance(v, (int, float)) and not isinstance(v, bool) and v > 0


def verifier(donnees):
    """Liste de (niveau, message) ; niveau : « ERREUR » (à corriger), « ATTENTION » (accepté,
    mais éteint en partie une détection : rapport humain, H3) ou « CONSEIL »."""
    m = []

    def erreur(t):
        m.append(("ERREUR", t))

    def attention(t):
        m.append(("ATTENTION", t))

    def conseil(t):
        m.append(("CONSEIL", t))

    def cles(objet, permises, ou):
        for k in objet:
            if k not in permises:
                proche = difflib.get_close_matches(str(k), permises, n=1, cutoff=0.6)
                erreur(f"{ou} : « {k} » n'est pas reconnu et serait IGNORÉ."
                       + (f" Vouliez-vous dire « {proche[0]} » ?" if proche else ""))

    if donnees is None:
        return [("ERREUR", "le fichier est vide. Partez du modèle : ./mcp-rachidar politique creer")]
    if not isinstance(donnees, dict):
        return [("ERREUR", "le fichier doit contenir des lignes « clé: valeur ». Partez du modèle : "
                           "./mcp-rachidar politique creer")]
    cles(donnees, CLES, "Fichier")
    for k in LISTES:
        if donnees.get(k) is not None and not isinstance(donnees[k], list):
            erreur(f"« {k} » doit être une liste (une ligne par élément, chacune commençant par « - »).")
    for v in _liste(donnees.get("versions_protocole_autorisees")):
        if not re.fullmatch(r"\d{4}-\d{2}-\d{2}", str(v)):
            erreur(f"versions_protocole_autorisees : « {v} » n'est pas une version MCP "
                   "(exemple : \"2026-07-28\").")
    for cle, permises in (("frequence", CLES_FREQUENCE), ("delais", CLES_DELAIS), ("conservation", CLES_CONSERVATION)):
        bloc = donnees.get(cle)
        if bloc is None:
            continue
        if not isinstance(bloc, dict):
            erreur(f"« {cle} » doit contenir des lignes « clé: valeur ».")
            continue
        cles(bloc, permises, f"« {cle} »")
        for k in permises & set(bloc):
            if not _positif(bloc[k]):
                erreur(f"« {cle} » : {k} doit être un nombre supérieur à zéro.")
    # H3 : réglages valides qui vident une règle de son sens. On les accepte (c'est votre
    # politique), mais on dit ce qu'ils éteignent, ici ET dans le tableau de bord.
    for dom in donnees.get("domaines_internes") if isinstance(donnees.get("domaines_internes"), list) else []:
        if str(dom).strip().strip(".").lower() in SUFFIXES_PUBLICS:
            attention(f"domaines_internes : « {dom} » appartient au public. Tout site en « .{str(dom).strip('.')} » "
                      "passerait pour un nom à vous : le piège des pages web (rebinding DNS) ne serait plus vu.")
    from mcp_common import FREQUENCE_SEUIL_DEFAUT
    seuil = (donnees.get("frequence") or {}).get("seuil_appels") if isinstance(donnees.get("frequence"), dict) else None
    if _positif(seuil) and seuil > 10 * FREQUENCE_SEUIL_DEFAUT:
        attention(f"frequence : un seuil de {seuil} appels éteint presque l'alerte de rafale (valeur "
                  f"conseillée : {FREQUENCE_SEUIL_DEFAUT}).")
    cloture = (donnees.get("delais") or {}).get("cloture_constat_secondes") if isinstance(
        donnees.get("delais"), dict) else None
    if _positif(cloture) and cloture < 3600:
        attention(f"delais : fermer un constat après {cloture} s le fait disparaître du SIEM presque aussitôt "
                  "(valeur conseillée : 86400, soit un jour).")
    sonde = donnees.get("sonde_active")
    if sonde is not None and not isinstance(sonde, dict):
        erreur("« sonde_active » doit contenir des lignes « clé: valeur ».")
    elif sonde:
        cles(sonde, CLES_SONDE, "« sonde_active »")
        for p in _liste(sonde.get("plages_autorisees")):
            try:
                reseau = ipaddress.ip_network(str(p), strict=False)
            except ValueError:
                erreur(f"sonde_active : « {p} » n'est pas une plage d'adresses (exemple : 10.0.0.0/24).")
                continue
            if sonde.get("actif") is True and not reseau.is_private:
                erreur(f"sonde_active : {p} est une plage PUBLIQUE. La sonde active ne doit "
                       "contacter que vos propres réseaux.")
        if sonde.get("adresses_source") and sonde.get("journaux"):
            attention("sonde_active : le trafic de " + ", ".join(map(str, sonde["adresses_source"] if isinstance(
                sonde["adresses_source"], list) else [sonde["adresses_source"]])) + " est ÉCARTÉ des détections quand "
                "il figure dans le journal de la sonde. Vérifiez que seule la sonde peut écrire ce journal.")
        if "actif" in sonde and not isinstance(sonde["actif"], bool):
            erreur("sonde_active : « actif » doit valoir true ou false, sans guillemets.")

    serveurs = donnees.get("serveurs")
    if not serveurs:
        conseil("aucun serveur déclaré : TOUT serveur MCP observé sera signalé comme non déclaré "
                "(normal au début : c'est votre liste de départ).")
    vus = {}
    for i, s in enumerate(serveurs if isinstance(serveurs, list) else [], 1):
        if not isinstance(s, dict):
            erreur(f"Serveur n° {i} : doit contenir des lignes « clé: valeur ».")
            continue
        ou = f"Serveur « {s.get('nom', f'n° {i}')} »"
        cles(s, CLES_SERVEUR, ou)
        if not s.get("nom"):
            conseil(f"{ou} : donnez-lui un « nom », il apparaîtra dans les constats.")
        if s.get("ip") and not _ip_valide(s["ip"]):
            erreur(f"{ou} : « {s['ip']} » n'est pas une adresse IP.")
        if s.get("port") is None:
            (attention if sum(1 for x in serveurs if isinstance(x, dict) and x.get("ip") == s.get("ip")) > 1
             and s.get("ip") else conseil)(
                f"{ou} : sans « port », la déclaration vaut pour TOUS les ports de cette machine ; un autre "
                "serveur lancé sur la même adresse passerait pour celui-ci.")
        elif not _port_valide(s["port"]):
            erreur(f"{ou} : le port « {s['port']} » doit être un nombre entre 1 et 65535, sans guillemets.")
        for k in ("noms_dns", "outils_autorises", "sorties_autorisees"):
            if s.get(k) is not None and not isinstance(s[k], list):
                erreur(f"{ou} : « {k} » doit être une liste (lignes commençant par « - »).")
        noms = [str(n).lower() for n in _liste(s.get("noms_dns"))] if isinstance(
            s.get("noms_dns"), (list, type(None))) else []
        if not s.get("ip"):
            if not set(noms) - {"localhost", "127.0.0.1", "::1"}:
                erreur(f"{ou} : il ne sera JAMAIS reconnu. Ajoutez son « ip » (recommandé) ou un vrai "
                       "nom dans « noms_dns » (localhost ne désigne aucun serveur précis).")
            else:
                conseil(f"{ou} : ajoutez son « ip » si elle est fixe. Sans elle, il est reconnu par son "
                        "nom, qu'un client malveillant peut imiter.")
        if isinstance(s.get("outils_autorises"), list):
            formes = {}
            for outil in map(str, s["outils_autorises"]):
                codes = noms_suspects.caracteres_inhabituels(outil)
                if codes:
                    attention(f"{ou} : l'outil « {outil} » contient des caractères trompeurs ({', '.join(codes[:5])}). "
                              "Quelqu'un a peut-être fait autoriser une imitation : comparez avec le responsable.")
                jumeau = formes.setdefault(noms_suspects.replier(outil), outil)
                if jumeau != outil:
                    attention(f"{ou} : « {jumeau} » et « {outil} » se ressemblent trop. L'un des deux est-il une "
                              "imitation de l'autre ?")
        if not s.get("outils_autorises"):
            conseil(f"{ou} : aucun « outils_autorises » : tout appel d'outil sera signalé.")
        if not s.get("responsable"):
            conseil(f"{ou} : indiquez un « responsable » à prévenir en cas de constat.")
        cle = (str(s.get("ip") or ",".join(sorted(noms))), s.get("port"))
        if cle in vus:
            erreur(f"{ou} : même adresse et même port que « {vus[cle]} » ; seul le premier compte.")
        vus.setdefault(cle, s.get("nom", f"n° {i}"))
        for d in s["sorties_autorisees"] if isinstance(s.get("sorties_autorisees"), list) else []:
            if not isinstance(d, dict):
                erreur(f"{ou} : une sortie s'écrit {{ ip: 10.0.0.1, port: 443 }}.")
                continue
            cles(d, CLES_SORTIE, f"{ou}, sorties_autorisees")
            if not d.get("ip") and not d.get("hote"):
                erreur(f"{ou} : une sortie sans « ip » autoriserait TOUTES les destinations.")
            elif d.get("ip") and not _ip_valide(d["ip"]):
                erreur(f"{ou} : sortie « {d['ip']} » : ce n'est pas une adresse IP.")
        if isinstance(s.get("sorties_autorisees"), list) and s["sorties_autorisees"] and not s.get("ip"):
            erreur(f"{ou} : « sorties_autorisees » n'a d'effet qu'avec l'« ip » du serveur.")
    return m


def verifier_fichier(chemin):
    from politique import charger_yaml            # refuse les alias (pentest L17)
    try:
        with open(chemin, encoding="utf-8") as f:
            donnees = charger_yaml(f)
    except FileNotFoundError:
        return [("ERREUR", f"fichier introuvable : {chemin}. Pour en créer un : ./mcp-rachidar politique creer")]
    except (OSError, UnicodeDecodeError) as e:
        return [("ERREUR", f"fichier illisible : {e}")]
    except yaml.YAMLError as e:
        marque = getattr(e, "problem_mark", None)
        ou = f" à la ligne {marque.line + 1}" if marque else ""
        return [("ERREUR", f"écriture YAML incorrecte{ou}. Vérifiez l'alignement (des espaces, jamais de "
                           "tabulation) et l'espace après chaque « : ».")]
    return verifier(donnees)


def main():
    if len(sys.argv) != 2:
        sys.exit(__doc__)
    messages = verifier_fichier(sys.argv[1])
    for niveau, texte in messages:
        print(f"[{niveau}] {texte}")
    nb = sum(1 for n, _ in messages if n == "ERREUR")
    print(f"{sys.argv[1]} : " + (f"{nb} erreur(s) à corriger" if nb else "aucune erreur"))
    return 1 if nb else 0


if __name__ == "__main__":
    sys.exit(main())
