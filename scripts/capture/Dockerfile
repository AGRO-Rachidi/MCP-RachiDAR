# Conteneur de capture réseau du labo MCP-RachiDAR.
#
# Pourquoi un conteneur : capturer sans sudo. Le conteneur reçoit la seule
# capacité NET_RAW (--cap-add) et s'attache à l'espace réseau d'une cible
# (--network container:<cible>) : il voit exactement le trafic de cette cible,
# rien d'autre, et n'a besoin d'aucun droit administrateur sur l'hôte.
#
# Pourquoi ces versions : image de base et paquet épinglés pour que la capture
# soit reproductible (même binaire tcpdump d'une exécution à l'autre).
# Image de base figée par son empreinte (audit du 2026-12-19) : le nom seul peut être
# republié avec un autre contenu ; l'empreinte garantit qu'une reconstruction future
# repart exactement de la même base que celle de nos mesures.
FROM alpine:3.20.3@sha256:1e42bbe2508154c9126d48c2b8a75420c3544343bf86fd041fb7527e017a4b4a
RUN apk add --no-cache tcpdump=4.99.4-r1
ENTRYPOINT ["tcpdump"]
