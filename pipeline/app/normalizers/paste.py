"""Paste sites — dumps whose value is almost entirely in the body text.

See docs/sources/paste.md."""

from __future__ import annotations

from typing import Any

from ..schema import CanonicalEvent
from .base import extract_observables, first_of, parse_timestamp
from .registry import register

@register("paste")
def normalize_paste(raw: dict[str, Any]) -> CanonicalEvent:
    """Pastebin-style dumps — value is almost entirely in the body text."""
    event = CanonicalEvent(source="paste", event_type="paste")
    event.severity = first_of(raw, "severity", default="medium")
    event.confidence = int(raw.get("confidence", 50) or 50)
    event.observed_at = parse_timestamp(first_of(raw, "date", "created_at", "timestamp"))
    event.url = first_of(raw, "url", "link")
    event.title = first_of(raw, "title", "key", default="Paste")
    event.description = first_of(raw, "content", "body", "text")[:10000]
    event.add_tag("paste")
    extract_observables(event, event.description, event.url)
    return event
