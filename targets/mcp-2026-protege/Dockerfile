# Cible "target-mcp-2026-protege" (M9.1) : serveur MCP officiel (SDK Python
# mcp 2.3.0, même version que target-mcp-2026) servi en HTTPS et PROTÉGÉ par
# OAuth : sans jeton, réponse 401 avec WWW-Authenticate (resource_metadata) et
# document de métadonnées RFC 9728, comme l'exige la spécification
# d'autorisation MCP. On utilise le code des mainteneurs, pas un imitateur :
# la sonde active est éprouvée sur le comportement réel du SDK.
#
# Le certificat auto-signé n'est PAS dans l'image : il est monté au lancement
# (/certs), créé dans mesures/ par le script de démonstration (non versionné).
# Image de base figée par son empreinte (audit du 2026-12-19) : le nom seul peut être
# republié avec un autre contenu ; l'empreinte garantit qu'une reconstruction future
# repart exactement de la même base que celle de nos mesures.
FROM python:3.12.11-slim@sha256:47ae396f09c1303b8653019811a8498470603d7ffefc29cb07c88f1f8cb3d19f
WORKDIR /app
RUN pip install --no-cache-dir "mcp==2.3.0"
COPY server.py .
EXPOSE 6402
CMD ["python", "server.py"]
