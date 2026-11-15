"""Shared building blocks for every normalizer.

Normalization answers "how is this source's shape expressed in ours?" — it does
not hunt for indicators inside text. That is the extractors' job, reached here
through `extract_observables`.
"""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any

from ..extractors import extract
from ..schema import CanonicalEvent, now_iso


def first_of(raw: dict[str, Any], *keys: str, default: str = "") -> str:
    """The first key that carries a value.

    Sources rename fields between versions and between feeds of the same
    family, so every mapping lists the spellings it accepts rather than
    breaking when one of them changes.
    """
    for key in keys:
        value = raw.get(key)
        if value not in (None, "", [], {}):
            return str(value)
    return default


def parse_timestamp(value: Any) -> str:
    """Whatever a source calls a date -> ISO-8601 UTC.

    Sources are wildly inconsistent here: epoch seconds, epoch milliseconds,
    '2026-01-15', RFC 2822, ISO with a Z. An unparsable value becomes 'now'
    rather than an error, because a wrong timestamp must not lose an event.
    """
    if value in (None, ""):
        return now_iso()
    if isinstance(value, (int, float)):
        seconds = value / 1000 if value > 1e11 else value
        try:
            return datetime.fromtimestamp(seconds, tz=timezone.utc).isoformat(timespec="seconds")
        except (OverflowError, OSError, ValueError):
            return now_iso()
    text = str(value).strip()
    if text.endswith("Z"):
        text = text[:-1] + "+00:00"
    for parser in (
        lambda t: datetime.fromisoformat(t),
        lambda t: datetime.strptime(t, "%Y-%m-%d %H:%M:%S"),
        lambda t: datetime.strptime(t, "%Y-%m-%d"),
        lambda t: datetime.strptime(t, "%d/%m/%Y"),
        lambda t: datetime.strptime(t, "%a, %d %b %Y %H:%M:%S %z"),
    ):
        try:
            parsed = parser(text)
            if parsed.tzinfo is None:
                parsed = parsed.replace(tzinfo=timezone.utc)
            return parsed.astimezone(timezone.utc).isoformat(timespec="seconds")
        except (ValueError, TypeError):
            continue
    return now_iso()


def extract_observables(event: CanonicalEvent, *texts: str) -> None:
    """Run the extraction layer over free text and attach what it finds."""
    for type_, value in extract(*texts):
        event.add_observable(type_, value)
