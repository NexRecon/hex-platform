"""Fallback for a source that has no dedicated normalizer yet.

Nothing is dropped just because the mapping is missing: free text is still run
through the extractors, and the event is tagged 'unmapped-source' so it is easy
to find every source that still needs a proper mapping.
"""

from __future__ import annotations

from typing import Any

from ..schema import CanonicalEvent
from .base import extract_observables, first_of, parse_timestamp
from .registry import source_of


def normalize_generic(raw: dict[str, Any]) -> CanonicalEvent:
    """Fallback for a source with no dedicated normalizer yet."""
    source = source_of(raw)
    event = CanonicalEvent(source=source, event_type=first_of(raw, "event_type", "type", default="other"))
    event.severity = first_of(raw, "severity", default="medium")
    event.confidence = int(raw.get("confidence", 40) or 40)
    event.observed_at = parse_timestamp(first_of(raw, "observed_at", "timestamp", "date", "created_at"))
    event.url = first_of(raw, "url", "link")
    event.title = first_of(raw, "title", "name", "subject")
    event.description = first_of(raw, "description", "content", "body", "text", "snippet")[:10000]
    event.add_tag("unmapped-source")

    for item in raw.get("observables", []) or []:
        if isinstance(item, dict) and item.get("value"):
            event.add_observable(str(item.get("type", "")).lower(), str(item["value"]), str(item.get("description", "")))

    extract_observables(event, event.title, event.description, event.url)
    event.meta = {k: v for k, v in raw.items() if k not in ("content", "body", "text", "observables")}
    return event
