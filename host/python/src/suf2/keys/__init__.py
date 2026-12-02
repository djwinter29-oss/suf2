"""Local key generation and master-key bundle handling."""

from .generator import generate_keys
from .master import load_master_key

__all__ = ["generate_keys", "load_master_key"]
