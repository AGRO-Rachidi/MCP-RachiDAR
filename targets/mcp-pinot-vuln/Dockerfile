# Cible vulnérable — CVE-2026-49257 (confused deputy)
# mcp-pinot-server <= 3.0.1 : serveur HTTP MCP lié à 0.0.0.0:8080 sans
# authentification par défaut. Tout outil MCP (SQL, schéma, config table)
# accessible à n'importe quel appelant réseau. Le serveur relaie les appels
# avec ses propres identifiants Pinot → confused-deputy.
# Référence : GHSA-73cv-556c-w3g6, CVSS 10.0
#
# NOTE : aucun vrai cluster Pinot n'est nécessaire pour prouver l'absence
# d'authentification — on prouve que la requête est traitée sans badge,
# indépendamment de ce qu'il y a derrière.

FROM python:3.12-slim

WORKDIR /app

# Version épinglée à 3.0.1 (dernière version vulnérable avant le correctif 3.1.0)
RUN pip install --no-cache-dir mcp-pinot-server==3.0.1

# Configuration factice — prouve l'absence d'auth sans vrai cluster Pinot
ENV PINOT_CONTROLLER_URL=http://fake-pinot:9000
ENV PINOT_BROKER_URL=http://fake-pinot:9000
# Les trois valeurs suivantes reproduisent exactement les défauts de config
# documentés dans PYSEC-2026-410 (root cause) :
ENV OAUTH_ENABLED=false
ENV MCP_HOST=0.0.0.0
ENV MCP_PORT=8080

EXPOSE 8080

CMD ["python", "-m", "mcp_pinot.server"]
