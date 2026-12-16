#!/usr/bin/env python3
"""
MCP-RachiDAR : politique déclarative des serveurs MCP autorisés (gouvernance).

Pourquoi : les règles de détection disent si une requête est dangereuse ;
elles ne peuvent pas dire si un serveur a le DROIT d'exister, ni si un outil
a le droit d'être appelé. Cette réponse appartient à l'organisation. Elle est
écrite dans policy/mcp_autorises.yml et ce module la confronte au trafic.

Alertes produites (mêmes champs que les autres alertes) :
  - SERVEUR_NON_DECLARE        : serveur MCP observé, absent de la politique
                                 (serveur fantôme, OWASP MCP09) ;
  - OUTIL_NON_AUTORISE         : tools/call d'un outil hors liste du serveur ;
  - VERSION_PROTOCOLE_OBSOLETE : version du protocole hors liste autorisée.
Et une réduction de faux positifs : les noms DNS déclarés d'un serveur ne
déclenchent plus REBINDING_DNS (faux positif observé sur la capture réelle).

Identification d'un serveur : par IP et port quand l'entrée donne une IP
fixe ; sinon par nom DNS (en-tête Host) et port, car les IP changent (DHCP,
conteneurs) alors que les noms restent.

Dépendance : PyYAML (déjà requise par les tests des règles Sigma).
"""

import json
import os

import yaml

import noms_suspects

TYPES_POLITIQUE = {"SERVEUR_NON_DECLARE", "OUTIL_NON_AUTORISE",
                   "VERSION_PROTOCOLE_OBSOLETE"}


# Noms qui ne désignent jamais un serveur précis : tout client local les envoie.
NOMS_BOUCLE_LOCALE = {"localhost", "127.0.0.1", "::1", "0.0.0.0"}


class _ChargeurSansAlias(yaml.SafeLoader):
    """SafeLoader qui refuse les alias (&nom, *nom).

    Pentest L17 (2026-12-15) : quelques lignes d'alias imbriqués (« billion laughs ») se
    déplient en gigaoctets. Une politique n'en a jamais besoin."""

    def compose_node(self, parent, index):
        if self.check_event(yaml.events.AliasEvent):
            raise yaml.YAMLError("les alias YAML (*nom) ne sont pas acceptés dans une politique")
        return super().compose_node(parent, index)


def charger_yaml(flux):
    return yaml.load(flux, Loader=_ChargeurSansAlias)      # dérive de SafeLoader


class Politique:
    def __init__(self, donnees):
        donnees = donnees or {}
        self.versions_autorisees = [str(v) for v in
                                    donnees.get("versions_protocole_autorisees") or []]
        # M4.2 : domaines internes (suffixes) et noms courts, pour que la règle
        # REBINDING_DNS distingue un nom interne légitime d'un nom inconnu.
        self.domaines_internes = [str(d) for d in donnees.get("domaines_internes") or []]
        self.noms_courts_internes = bool(donnees.get("noms_courts_internes", False))
        # M4.2 : seuil de fréquence configurable (défauts calibrés, mcp_common).
        freq = donnees.get("frequence") or {}
        from mcp_common import FREQUENCE_FENETRE_DEFAUT, FREQUENCE_SEUIL_DEFAUT
        self.frequence_fenetre = float(freq.get("fenetre_secondes", FREQUENCE_FENETRE_DEFAUT))
        self.frequence_seuil = int(freq.get("seuil_appels", FREQUENCE_SEUIL_DEFAUT))
        # Décision 4 du superviseur (validation de la 9-bis) : délais configurables
        # dans la politique, à valider par des analystes (M13.7).
        #  - fenêtre glissante de la démo en direct (9B.2) : lignes déjà lues revues ;
        #  - clôture d'un constat sans nouvelle preuve, pour le SIEM (9B.3).
        delais = donnees.get("delais") or {}
        self.fenetre_glissante = float(delais.get("fenetre_glissante_secondes", 60))
        self.delai_cloture = float(delais.get("cloture_constat_secondes", 24 * 3600))
        # M9.1 : adresses SOURCES de notre sonde active. Ses requêtes de
        # confirmation (POST /mcp avec Mcp-Method, sans jeton) déclencheraient
        # sinon les règles passives contre NOTRE propre trafic (constaté :
        # AUTH_ABSENTE à chaque sondage, et SERVEUR_NON_DECLARE sur un serveur
        # qui n'est même pas MCP). Les sondes passives écartent ces échanges en
        # les COMPTANT (jamais en silence). Revers assumé : un attaquant installé
        # sur la machine de la sonde serait masqué (docs/OBJECTIONS_RESTANTES.md).
        sonde = donnees.get("sonde_active") or {}
        self.sources_sonde_active = {str(ip) for ip in
                                     sonde.get("adresses_source") or []}
        # Décision du superviseur (point d'étape M9) : l'adresse seule est
        # usurpable (empoisonnement ARP). Un échange n'est écarté que s'il
        # correspond à une ligne du JOURNAL de la sonde : même adresse ET même
        # port source, même cible, envoi dans la fenêtre. Sans journal, rien
        # n'est écarté (par défaut on alerte).
        self.fenetre_sonde = float(sonde.get("fenetre_correlation_secondes", 10))
        self.envois_sonde = {}
        for chemin in sonde.get("journaux") or []:
            self.charger_journal_sonde(chemin)
        self.serveurs = []
        for s in donnees.get("serveurs") or []:
            sorties = []
            for d in s.get("sorties_autorisees") or []:
                sorties.append((str(d.get("hote") or d.get("ip") or "").lower(),
                                str(d.get("port", "")) if d.get("port") is not None else None))
            self.serveurs.append({
                "nom": s.get("nom", "sans-nom"),
                "ip": str(s["ip"]).strip() if s.get("ip") else None,
                "port": int(s["port"]) if s.get("port") is not None else None,
                "noms_dns": [str(n).lower() for n in s.get("noms_dns") or []],
                "responsable": s.get("responsable", ""),
                "outils_autorises": set(s.get("outils_autorises") or []),
                "sorties_autorisees": sorties,
            })

    @classmethod
    def charger(cls, chemin):
        # Une faute de frappe (« serveur: ») désactivait une règle EN SILENCE : chaque
        # chargement le dit désormais (analyzer/verifier_politique.py).
        import sys
        from verifier_politique import verifier
        with open(chemin, encoding="utf-8") as f:
            donnees = charger_yaml(f)
        for niveau, texte in verifier(donnees):
            if niveau == "ERREUR":
                print(f"[ATTENTION] politique {chemin} : {texte}", file=sys.stderr)
        return cls(donnees if isinstance(donnees, dict) else {})

    # -- identification ------------------------------------------------------

    @staticmethod
    def _nom_host(host):
        from mcp_common import _nom_hote       # gère aussi une IPv6 entre crochets
        return _nom_hote(host).lower()

    def _entrees_port(self, port):
        port = int(port) if port not in (None, "") else None
        return [s for s in self.serveurs if s["port"] in (None, port)]

    def entree_pour(self, ip, port, hosts_observes=()):
        """Entrée de politique correspondant au serveur, ou None.

        hosts_observes : valeurs d'en-tête Host vues vers ce serveur. Pour une
        entrée SANS IP, un seul nom déclaré suffit : un Host usurpé par un attaquant
        sur un serveur déclaré ne doit pas rendre ce serveur "non déclaré".
        """
        # M10 (audit du 2026-12-10, constat 3) : l'en-tête Host est écrit par le CLIENT.
        # Avant, un seul nom déclaré suffisait, même pour une entrée qui déclare une IP et
        # même si ce nom était « localhost » : un serveur fantôme à n'importe quelle adresse
        # devenait « déclaré » (et héritait de la liste d'outils autorisés). Désormais :
        # 1) une entrée qui déclare une IP n'est reconnue QUE par cette IP ;
        # 2) les noms de boucle locale n'identifient jamais un serveur (tout client local
        #    les envoie, quel que soit le serveur visé) ;
        # 3) une entrée sans IP reste reconnue par un nom DNS déclaré (limite assumée :
        #    un client peut forger ce nom ; déclarer l'IP quand elle est fixe).
        noms = {self._nom_host(h) for h in hosts_observes if h} - NOMS_BOUCLE_LOCALE
        for s in self._entrees_port(port):
            if s["ip"]:
                if s["ip"] == ip:
                    return s
                continue
            if noms & set(s["noms_dns"]):
                return s
        return None

    def reconnaitre(self, ip, port, hosts_observes=()):
        """Le serveur est-il déclaré, par QUELLE entrée, et à quoi l'a-t-on reconnu ?

        Rapport humain, H9 : « déclaré » cachait une différence importante. Une adresse ET un
        port désignent un serveur ; une adresse seule couvre tout ce qui tourne sur la
        machine ; un nom est écrit par le client, donc imitable."""
        e = self.entree_pour(ip, port, hosts_observes)
        if e is None:
            return {"declare": False}
        par = "nom" if not e["ip"] else ("adresse et port" if e["port"] is not None else "adresse seule")
        return {"declare": True, "entree": e["nom"], "reconnu_par": par}

    def hotes_declares(self, port):
        """Noms légitimes pour ce port (transmis à verifier_incoherence_host)."""
        noms = set()
        for s in self._entrees_port(port):
            noms.update(s["noms_dns"])
        return noms

    # -- règles ------------------------------------------------------------------

    def charger_journal_sonde(self, chemin):
        """Indexe les requêtes ENVOYÉES par la sonde : (ip, port source) -> liste
        de (instant d'envoi, cible « ip:port »)."""
        from datetime import datetime
        if not os.path.exists(chemin):
            return
        with open(chemin, encoding="utf-8") as f:
            for ligne in f:
                try:
                    e = json.loads(ligne)
                    ip_src, _, p_src = (e.get("source") or "").rpartition(":")
                    t = datetime.fromisoformat(e["ts_envoi"]).timestamp()
                except (ValueError, KeyError, TypeError):
                    continue
                if e.get("envoyee") and ip_src and p_src.isdigit():
                    self.envois_sonde.setdefault((ip_src, int(p_src)), []).append(
                        (t, e.get("cible")))

    def est_sonde_active(self, ip, port=None, ts=None, cible=None):
        """Vrai si l'échange correspond à une requête JOURNALISÉE de notre sonde :
        adresse déclarée ET (adresse, port source) dans le journal ET envoi dans
        la fenêtre ET même cible (si connue). Une adresse usurpée sans port ni
        instant concordants reste donc détectée."""
        if not ip or str(ip) not in self.sources_sonde_active:
            return False
        try:
            envois = self.envois_sonde.get((str(ip), int(port)), [])
            t = float(ts)
        except (TypeError, ValueError):
            return False
        return any(abs(t - te) <= self.fenetre_sonde and (cible is None or c == cible)
                   for te, c in envois)

    def outil_autorise(self, entree, outil):
        return entree is None or outil in entree["outils_autorises"]

    def sortie_autorisee(self, ip_serveur, ip_dest, port_dest):
        """Vrai si le serveur (identifié par IP) a le droit de contacter
        (ip_dest, port_dest). Un serveur non déclaré n'a aucune sortie
        autorisée : toute sortie observée est alors signalée."""
        for s in self.serveurs:
            if s["ip"] and s["ip"] == ip_serveur:
                for hote, port in s["sorties_autorisees"]:
                    if port not in (None, "", str(port_dest)):
                        continue
                    if hote in ("", ip_dest.lower(),
                                self._nom_host(ip_dest).lower() if ip_dest else ""):
                        return True
                return False
        return False

    def version_autorisee(self, version):
        """Vrai si autorisée, ou si on ne peut pas conclure (version inconnue,
        politique muette sur les versions)."""
        if not version or not self.versions_autorisees:
            return True
        return version in self.versions_autorisees


def alertes_politique_requete(politique, serveur, client, methode, version,
                              nom_outil, hosts_serveur, ts):
    """Alertes de politique d'UNE requête (outil, version)."""
    if politique is None:
        return []
    alertes = []
    base = {
        "timestamp": ts, "source": "mcp-rachidar", "cve": None,
        "serveur_ip": serveur[0], "serveur_port": serveur[1],
        "client_ip": client[0], "client_port": client[1],
        "methode": methode,
        "protocole_version": version["protocole_version"],
        "epoque": version["epoque"],
    }
    if not politique.version_autorisee(version["protocole_version"]):
        alertes.append(dict(base, type="VERSION_PROTOCOLE_OBSOLETE",
                            severite="MOYENNE",
                            detail=(f"Version {version['protocole_version']} hors "
                                    f"politique ({', '.join(politique.versions_autorisees)})")))
    if methode == "tools/call" and nom_outil:
        entree = politique.entree_pour(serveur[0], serveur[1], hosts_serveur)
        if entree is not None and not politique.outil_autorise(entree, nom_outil):
            # H11 : un nom qui IMITE un outil autorisé est dit tel, sinon l'analyste croit à
            # un faux positif et ajoute le nom piégé à sa politique.
            imite = noms_suspects.ressemble_a(nom_outil, entree["outils_autorises"])
            if imite:
                base["imite_outil"] = imite
            alertes.append(dict(base, type="OUTIL_NON_AUTORISE", severite="HAUTE",
                                outil=nom_outil, serveur_declare=entree["nom"],
                                responsable=entree["responsable"],
                                detail=(f"Outil '{nom_outil}' non autorisé sur "
                                        f"'{entree['nom']}'")))
    return alertes


def alertes_serveurs_non_declares(politique, serveurs, ts):
    """SERVEUR_NON_DECLARE, une alerte par serveur (niveau serveur).

    serveurs : dict {(ip, port): ensemble des Host observés}.
    """
    if politique is None:
        return []
    alertes = []
    for (ip, port), hosts in sorted(serveurs.items(), key=lambda kv: str(kv[0])):
        if politique.entree_pour(ip, port, hosts) is None:
            alertes.append({
                "timestamp": ts, "source": "mcp-rachidar",
                "type": "SERVEUR_NON_DECLARE", "cve": None, "severite": "HAUTE",
                "serveur_ip": ip, "serveur_port": port,
                "hosts_observes": sorted(h for h in hosts if h),
                "detail": "Serveur MCP observé, absent de la politique déclarative",
            })
    return alertes
