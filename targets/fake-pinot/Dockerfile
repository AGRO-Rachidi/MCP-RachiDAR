# Faux serveur Pinot, intercepte et journalise les requêtes de mcp-pinot
# pour prouver le mécanisme de confused deputy (CVE-2026-49257)
# Pas de vulnérabilité ici, c'est notre outil de preuve

# Image de base figée par son empreinte (audit du 2026-12-19) : le nom seul peut être
# republié avec un autre contenu ; l'empreinte garantit qu'une reconstruction future
# repart exactement de la même base que celle de nos mesures.
FROM python:3.12.11-slim@sha256:47ae396f09c1303b8653019811a8498470603d7ffefc29cb07c88f1f8cb3d19f

WORKDIR /app

RUN pip install --no-cache-dir flask==3.1.1

COPY fake_pinot.py .

EXPOSE 9000

CMD ["python", "fake_pinot.py"]
