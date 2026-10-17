#!/usr/bin/env python3
"""
MCP-SENTINEL — Corpus de validation fonctionnelle (trafic interne étiqueté).

Origine et étiquetage (honnêteté scientifique) :
  - Trafic FABRIQUÉ par l'équipe MCP-SENTINEL, pas capturé sur un tiers.
    Chaque requête est construite à la main par la fonction _req() ci-dessous.
  - Étiquetage fait à la main, à partir de la DÉFINITION des vulnérabilités
    (absence d'en-tête d'auth, Host incohérent, tools/list sans auth), et non
    à partir de la sortie de l'outil (pas de circularité : on n'étiquette pas
    avec le détecteur qu'on teste).
  - 12 requêtes : 6 malveillantes, 6 bénignes « piégeuses ».
  - But : validation FONCTIONNELLE et non-régression sur des cas connus.
    Ce corpus ne mesure PAS la performance sur trafic réel ; voir
    docs/PROPOSITION_EVALUATION.md pour le protocole d'évaluation tiers.

Ce corpus regroupe des requêtes HTTP MCP réalistes, chacune ANNOTÉE avec
les classes d'alerte qu'un détecteur correct DOIT produire (verite_terrain).
Il contient volontairement :

  - du trafic MALVEILLANT (doit lever une ou plusieurs alertes) ;
  - du trafic BÉNIN mais « piégeux » (authentifié, Host cohérent, reverse
    proxy légitime, agent interne) qui NE DOIT PAS lever d'alerte — c'est
    la seule façon de mesurer le taux de faux positifs.

Chaque cas est passé à la MÊME fonction evaluer_requete() que le chemin
PCAP de production. Le script validation_detection.py calcule à partir
d'ici la matrice de confusion et les métriques précision / rappel / F1.

Format d'un cas :
  (identifiant, payload_http_brut, ip_destination, set(types_attendus))

Les types possibles :
  AUTH_ABSENTE, REBINDING_DNS, INVENTAIRE_OUTILS_EXPOSE
"""


def _req(host, methode, auth=None, extra_headers=None):
    """Construit une requête HTTP MCP brute (CRLF) de façon lisible."""
    lignes = ["POST /mcp HTTP/1.1", f"Host: {host}",
              "Content-Type: application/json",
              "Accept: application/json, text/event-stream"]
    if auth:
        lignes.append(auth)
    if extra_headers:
        lignes.extend(extra_headers)
    corps = ('{"jsonrpc":"2.0","id":1,"method":"%s","params":{}}' % methode)
    return "\r\n".join(lignes) + "\r\n\r\n" + corps


# IP du serveur MCP légitime dans le labo isolé
IP_SRV = "127.0.0.1"

CORPUS = [
    # ===================== TRAFIC MALVEILLANT =====================
    # CVE-2025-49596 : initialize sans aucun en-tête d'auth
    ("mal-auth-initialize",
     _req(IP_SRV, "initialize"),
     IP_SRV, {"AUTH_ABSENTE"}),

    # CVE-2026-49257 : tools/list sans auth -> auth absente + inventaire exposé
    ("mal-toolslist-sans-auth",
     _req(IP_SRV, "tools/list"),
     IP_SRV, {"AUTH_ABSENTE", "INVENTAIRE_OUTILS_EXPOSE"}),

    # CVE-2026-49257 : tools/call sans auth (exécution outil non authentifiée)
    ("mal-toolscall-sans-auth",
     _req(IP_SRV, "tools/call"),
     IP_SRV, {"AUTH_ABSENTE"}),

    # CVE-2025-66414 : Host falsifié mais requête authentifiée -> rebinding seul
    ("mal-rebinding-host-externe",
     _req("attacker.evil.com", "initialize", auth="Authorization: Bearer tok"),
     IP_SRV, {"REBINDING_DNS"}),

    # Cumul réaliste : ni auth, ni Host cohérent, sur tools/list
    ("mal-combo-complet",
     _req("evil.example.net", "tools/list"),
     IP_SRV, {"AUTH_ABSENTE", "REBINDING_DNS", "INVENTAIRE_OUTILS_EXPOSE"}),

    # Rebinding via sous-domaine attaquant pointant sur l'IP locale
    ("mal-rebinding-sous-domaine",
     _req("local.attacker.test", "tools/call",
          auth="X-API-Key: abc123"),
     IP_SRV, {"REBINDING_DNS"}),

    # ===================== TRAFIC BÉNIN (pièges à faux positifs) =====
    # Agent authentifié par Bearer, Host = IP du serveur -> AUCUNE alerte
    ("benin-bearer-ip",
     _req("127.0.0.1:6300", "initialize", auth="Authorization: Bearer s3cr3t"),
     IP_SRV, set()),

    # Agent authentifié par X-API-Key, Host = localhost -> AUCUNE alerte
    ("benin-apikey-localhost",
     _req("localhost:6300", "tools/list", auth="X-API-Key: deadbeef"),
     IP_SRV, set()),

    # tools/list AUTHENTIFIÉ : piège classique — ne doit PAS lever INVENTAIRE
    ("benin-toolslist-authentifie",
     _req("127.0.0.1", "tools/list", auth="Authorization: Bearer valide"),
     IP_SRV, set()),

    # Jeton MCP maison (x-mcp-token) reconnu comme auth -> AUCUNE alerte
    ("benin-xmcptoken",
     _req("127.0.0.1", "tools/call", auth="X-MCP-Token: jeton-interne"),
     IP_SRV, set()),

    # Agent interne authentifié, Host = localhost, méthode ping -> AUCUNE
    ("benin-ping-localhost",
     _req("localhost", "ping", auth="X-Auth-Token: interne"),
     IP_SRV, set()),

    # tools/call authentifié avec Host cohérent -> AUCUNE alerte
    ("benin-toolscall-authentifie",
     _req("127.0.0.1:6300", "tools/call", auth="Authorization: Bearer ok"),
     IP_SRV, set()),
]
