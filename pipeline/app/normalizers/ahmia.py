"""Ahmia — search results over Tor hidden services.

See docs/sources/ahmia.md."""

from __future__ import annotations

from typing import Any

from ..schema import CanonicalEvent
from .base import extract_observables, first_of, parse_timestamp
from .registry import register

@register("ahmia")
def normalize_ahmia(raw: dict[str, Any]) -> CanonicalEvent:
    """Ahmia search results over Tor hidden services."""
    event = CanonicalEvent(source="ahmia", event_type="onion_service")
    event.severity = first_of(raw, "severity", default="medium")
    event.confidence = int(raw.get("confidence", 60) or 60)
    event.observed_at = parse_timestamp(first_of(raw, "last_seen", "crawled_at", "date"))
    event.url = first_of(raw, "url", "link", "onion_url")
    event.title = first_of(raw, "title", "name", default="Onion service")
    event.description = first_of(raw, "description", "snippet", "content")
    event.add_tag("darkweb")
    event.add_tag("tor")
    extract_observables(event, event.url, event.title, event.description)
    return event
