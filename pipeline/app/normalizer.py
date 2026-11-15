"""Compatibility shim — the implementation moved.

Extraction and normalization used to live together in this file. They are now
two layers, each testable on its own:

    app/extractors/    "what indicators are inside this data?"
    app/normalizers/   "how does this source's shape become ours?"

This module re-exports the normalizer entry points so existing imports keep
working. New code should import from app.normalizers directly.
"""

from __future__ import annotations

from .normalizers import (  # noqa: F401
    extract_observables,
    known_sources,
    normalize,
    normalize_generic,
    parse_timestamp,
    register,
)
from .normalizers.base import first_of as _first  # noqa: F401  (old private name)

__all__ = [
    "normalize",
    "normalize_generic",
    "known_sources",
    "register",
    "parse_timestamp",
    "extract_observables",
]
