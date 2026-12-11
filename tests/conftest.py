"""Configuration pytest : rend analyzer/ et tests/ importables."""
import os
import sys

RACINE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
# Les tests ne dépendent pas du .env de la machine.
os.environ["MCP_RACHIDAR_SANS_ENV"] = "1"
sys.path.insert(0, os.path.join(RACINE, "analyzer"))
sys.path.insert(0, os.path.join(RACINE, "tests"))
