# Poste de travail SIMULÉ (M9.3) : un utilisateur, des clients MCP configurés,
# de VRAIS serveurs MCP (SDK officiel mcp 2.3.0) lancés en stdio et en HTTP,
# et osquery pour l'inventaire. Jetable : rien n'est persistant.
#
# osquery n'est pas réinstallé par un gestionnaire de paquets : on copie le
# dossier /opt/osquery de l'image OFFICIELLE à version figée (ses binaires
# embarquent leurs dépendances), dans l'image Python déjà utilisée par le labo.
# Image de base figée par son empreinte (audit du 2026-12-19) : le nom seul peut être
# republié avec un autre contenu ; l'empreinte garantit qu'une reconstruction future
# repart exactement de la même base que celle de nos mesures.
FROM osquery/osquery:5.17.0-ubuntu24.04@sha256:e69a308fd35dc9e2c1cffc4ff5a2ddc1adbfb7cb4dfd6d90bc567554ddd7cebb AS osquery
FROM python:3.12.11-slim@sha256:47ae396f09c1303b8653019811a8498470603d7ffefc29cb07c88f1f8cb3d19f
COPY --from=osquery /opt/osquery /opt/osquery
RUN pip install --no-cache-dir "mcp==2.3.0" \
    && useradd -m -s /bin/bash alice
COPY preparer_poste.sh /usr/local/bin/preparer_poste.sh
COPY serveurs/ /opt/
CMD ["sleep", "infinity"]
