"""TorBot — crawl output: a page plus the links it points to.

See docs/sources/torbot.md."""

from __future__ import annotations

from typing import Any

from ..schema import CanonicalEvent
from .base import extract_observables, first_of, parse_timestamp
from .registry import register

@register("torbot")
def normalize_torbot(raw: dict[str, Any]) -> CanonicalEvent:
    """TorBot crawl output: a page plus the links it points to."""
    event = CanonicalEvent(source="torbot", event_type="onion_service")
    event.severity = first_of(raw, "severity", default="medium")
    event.confidence = int(raw.get("confidence", 60) or 60)
    event.observed_at = parse_timestamp(first_of(raw, "crawled_at", "timestamp", "date"))
    event.url = first_of(raw, "url", "link")
    event.title = first_of(raw, "title", default="Crawled onion page")
    event.description = first_of(raw, "content", "text", "body", "description")[:5000]
    event.add_tag("darkweb")
    event.add_tag("crawler")

    for link in raw.get("links", []) or []:
        link = str(link)
        if ".onion" in link.lower():
            event.add_observable("onion", link.split("//")[-1].split("/")[0].lower(), "linked service")
        else:
            event.add_observable("url", link, "linked page")

    extract_observables(event, event.url, event.title, event.description)
    return event
