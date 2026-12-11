# Conteneur de capture réseau du labo MCP-RachiDAR.
#
# Pourquoi un conteneur : capturer sans sudo. Le conteneur reçoit la seule
# capacité NET_RAW (--cap-add) et s'attache à l'espace réseau d'une cible
# (--network container:<cible>) : il voit exactement le trafic de cette cible,
# rien d'autre, et n'a besoin d'aucun droit administrateur sur l'hôte.
#
# Pourquoi ces versions : image de base et paquet épinglés pour que la capture
# soit reproductible (même binaire tcpdump d'une exécution à l'autre).
FROM alpine:3.20.3
RUN apk add --no-cache tcpdump=4.99.4-r1
ENTRYPOINT ["tcpdump"]
