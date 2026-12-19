# Cible vulnérable, CVE-2026-49257 (confused deputy)
# mcp-pinot-server <= 3.0.1 : serveur HTTP MCP lié à 0.0.0.0:8080 sans
# authentification par défaut. Tout outil MCP (SQL, schéma, config table)
# accessible à n'importe quel appelant réseau. Le serveur relaie les appels
# avec ses propres identifiants Pinot → confused-deputy.
# Référence : CVE-2026-49257, CVSS 10.0 (détails dans docs/REFERENCES.md)
#
# NOTE : aucun vrai cluster Pinot n'est nécessaire pour prouver l'absence
# d'authentification, on prouve que la requête est traitée sans badge,
# indépendamment de ce qu'il y a derrière.

# Image de base figée par son empreinte (audit du 2026-12-19) : le nom seul peut être
# republié avec un autre contenu ; l'empreinte garantit qu'une reconstruction future
# repart exactement de la même base que celle de nos mesures.
FROM python:3.12.11-slim@sha256:47ae396f09c1303b8653019811a8498470603d7ffefc29cb07c88f1f8cb3d19f

WORKDIR /app

# Version épinglée à 3.0.1 (dernière version vulnérable avant le correctif 3.1.0)
RUN pip install --no-cache-dir mcp-pinot-server==3.0.1

# Configuration factice, prouve l'absence d'auth sans vrai cluster Pinot
ENV PINOT_CONTROLLER_URL=http://fake-pinot:9000
ENV PINOT_BROKER_URL=http://fake-pinot:9000
# Les trois valeurs suivantes reproduisent les défauts de configuration
# décrits dans docs/REFERENCES.md (cause racine) :
ENV OAUTH_ENABLED=false
ENV MCP_HOST=0.0.0.0
ENV MCP_PORT=8080

EXPOSE 8080

CMD ["python", "-m", "mcp_pinot.server"]
