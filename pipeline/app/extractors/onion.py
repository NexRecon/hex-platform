"""Tor hidden service addresses.

Runs before the domain extractor: '.onion' matches the shape of a domain, but
it is a different kind of thing and must not be filed as one.
Both address formats are matched: v2 (16 chars, legacy) and v3 (56 chars).
"""

from __future__ import annotations

import re

from .base import Context, register_extractor

ONION_RE = re.compile(r"\b[a-z2-7]{16}(?:[a-z2-7]{40})?\.onion\b", re.IGNORECASE)


@register_extractor("onion", order=20, description="Tor hidden service addresses")
def find_onions(text: str, _context: Context):
    for match in ONION_RE.findall(text):
        yield match.lower()
