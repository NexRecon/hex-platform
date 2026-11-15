"""RansomWatch — ransomware leak-site victim posts.

See docs/sources/ransomwatch.md."""

from __future__ import annotations

from typing import Any

from ..schema import CanonicalEvent
from .base import extract_observables, first_of, parse_timestamp
from .registry import register

@register("ransomwatch")
def normalize_ransomwatch(raw: dict[str, Any]) -> CanonicalEvent:
    """Ransomware leak-site victim posts."""
    event = CanonicalEvent(source="ransomwatch", event_type="ransomware_post")
    event.severity = first_of(raw, "severity", default="critical")
    event.confidence = int(raw.get("confidence", 75) or 75)
    event.observed_at = parse_timestamp(first_of(raw, "discovered", "published", "date"))
    group = first_of(raw, "group_name", "group", "actor", default="unknown")
    victim = first_of(raw, "post_title", "victim", "company", default="unknown victim")
    event.url = first_of(raw, "url", "post_url")
    event.title = f"{group} claims {victim}"
    event.description = first_of(raw, "description", default=f"Victim '{victim}' listed on the {group} leak site.")
    event.add_observable("domain", first_of(raw, "victim_domain", "website"), "victim domain")
    event.add_tag("ransomware")
    event.add_tag(f"actor:{group.lower().replace(' ', '-')}")
    event.meta = {"actor": group, "victim": victim}
    extract_observables(event, event.url, event.description)
    return event
