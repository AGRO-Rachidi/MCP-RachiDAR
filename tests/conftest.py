"""Configuration pytest : rend analyzer/ et tests/ importables."""
import os
import sys

RACINE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(RACINE, "analyzer"))
sys.path.insert(0, os.path.join(RACINE, "tests"))
