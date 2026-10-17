# Faux serveur Pinot, intercepte et journalise les requêtes de mcp-pinot
# pour prouver le mécanisme de confused deputy (CVE-2026-49257)
# Pas de vulnérabilité ici, c'est notre outil de preuve

FROM python:3.12.11-slim

WORKDIR /app

RUN pip install --no-cache-dir flask==3.1.1

COPY fake_pinot.py .

EXPOSE 9000

CMD ["python", "fake_pinot.py"]
