"""URLs. Runs first: a URL contains a host that later extractors must not
claim a second time as a bare domain."""

from __future__ import annotations

import re

from .base import Context, register_extractor

URL_RE = re.compile(r"\bhttps?://[^\s<>\"')]+", re.IGNORECASE)

# Trailing punctuation belongs to the sentence, not to the URL.
_TRAILING = ".,;:)]}\"'>"


@register_extractor("url", order=10, description="http/https links in free text")
def find_urls(text: str, _context: Context):
    for match in URL_RE.findall(text):
        yield match.rstrip(_TRAILING)
