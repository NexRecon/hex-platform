"""Normalization layer — "how does this source's shape become ours?"

Adding a source means adding ONE file here plus its document in
docs/sources/. Nothing else in the platform changes: not the pipeline, not the
connector, not OpenCTI.

    from app.normalizers import normalize, known_sources
"""

from __future__ import annotations

from typing import Any

from ..schema import CanonicalEvent, now_iso
from .base import extract_observables, first_of, parse_timestamp
from .generic import normalize_generic
from .registry import get, known_sources, register, source_of

# Imported for their side effect: each module registers itself.
from . import leakradar, ahmia, torbot, ransomwatch, paste  # noqa: F401,E402


def normalize(raw: dict[str, Any]) -> CanonicalEvent:
    """Entry point used by the pipeline.

    A source with no registered normalizer falls back to the generic one rather
    than being rejected — an unmapped source is a gap in our coverage, not a
    reason to lose the data.
    """
    handler = get(source_of(raw)) or normalize_generic
    event = handler(raw)
    event.ingested_at = parse_timestamp(raw.get("collected_at")) if raw.get("collected_at") else now_iso()
    event.meta.setdefault("collector_id", raw.get("collector_id", ""))
    return event


__all__ = [
    "normalize",
    "normalize_generic",
    "known_sources",
    "register",
    "parse_timestamp",
    "extract_observables",
    "first_of",
]
