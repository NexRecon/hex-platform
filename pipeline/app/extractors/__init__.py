"""Extraction layer — "what is inside this data?"

Importing this package registers every extractor. Order matters and is declared
per module; see base.py.

    from app.extractors import extract
    extract("contact ops@corp.example.com from 203.0.113.10")
    -> [("email", "ops@corp.example.com"), ("ipv4", "203.0.113.10"), ...]
"""

from .base import Extractor, extract, register_extractor, registered

# Imported for their side effect: each module registers itself.
from . import url, onion, email, ip, hash, cve, crypto, domain  # noqa: F401,E402

__all__ = ["Extractor", "extract", "register_extractor", "registered"]
