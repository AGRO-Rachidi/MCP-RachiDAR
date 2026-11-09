# Instantané du registre MCP officiel

This data comes from the Official MCP Registry.

| Champ | Valeur |
|---|---|
| Fichier | `instantane-2026-11-09.json.gz` (gzip reproductible, 1,0 Mo ; 12 Mo en clair) |
| Empreinte | `SHA256SUMS` (SHA-256 du fichier compressé) |
| Source | https://registry.modelcontextprotocol.io, `GET /v0.1/servers?limit=100&version=latest`, pagination par `metadata.nextCursor` |
| Collecte | du 2026-11-09T13:27:41Z au 2026-11-09T13:54:50Z, 604 pages. Instantané NON atomique : le registre a pu changer pendant la collecte |
| Contenu | 60 358 serveurs (dernière version de chacun) : 59 409 actifs, 949 dépréciés ; 40 470 avec au moins un point d'accès distant |
| Licence des données | CC0 1.0 Universal (conditions d'utilisation du registre, article 10, en vigueur le 2025-09-02, consultées le 2026-11-09 : https://modelcontextprotocol.io/registry/terms-of-service) |
| Outil | `scripts/telecharger_registre_mcp.py` (une page par seconde ; ne contacte que l'API du registre, jamais un serveur listé) |

## Champs conservés (minimisation)

Pour chaque serveur : `name`, `version`, `status`, `remotes` (type et URL) et le
NOMBRE de paquets. Tout le reste est écarté : descriptions, icônes, dépôts,
variables d'environnement documentées. Les identifiants contiennent souvent un
nom d'utilisateur GitHub (`io.github.<utilisateur>/...`) : c'est une donnée
personnelle publiée volontairement par son auteur (article 11 des conditions),
conservée parce que c'est le seul identifiant du serveur.

## Usage

`analyzer/registre_mcp.py` indexe les noms d'hôte EXACTS des points d'accès
distants (docs/REGISTRE_MCP.md). Un instantané vieillit : à refaire
régulièrement, en gardant l'ancien pour la reproductibilité.
