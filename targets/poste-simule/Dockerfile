# Poste de travail SIMULÉ (M9.3) : un utilisateur, des clients MCP configurés,
# de VRAIS serveurs MCP (SDK officiel mcp 2.3.0) lancés en stdio et en HTTP,
# et osquery pour l'inventaire. Jetable : rien n'est persistant.
#
# osquery n'est pas réinstallé par un gestionnaire de paquets : on copie le
# dossier /opt/osquery de l'image OFFICIELLE à version figée (ses binaires
# embarquent leurs dépendances), dans l'image Python déjà utilisée par le labo.
FROM osquery/osquery:5.17.0-ubuntu24.04 AS osquery
FROM python:3.12.11-slim
COPY --from=osquery /opt/osquery /opt/osquery
RUN pip install --no-cache-dir "mcp==2.3.0" \
    && useradd -m -s /bin/bash alice
COPY preparer_poste.sh /usr/local/bin/preparer_poste.sh
COPY serveurs/ /opt/
CMD ["sleep", "infinity"]
