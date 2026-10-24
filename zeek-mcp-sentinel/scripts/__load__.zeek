# Point d'entrée du paquet : Zeek charge ce fichier quand on charge le dossier
# (par exemple `zeek -r capture.pcap ./zeek-mcp-sentinel/scripts`, ou
# `@load packages` après installation par zkg).
@load ./main
