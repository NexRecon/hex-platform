"""IPv4 addresses.

The regex matches anything shaped like four numbers; whether the value is kept
is decided by validator.keep_ip, which drops private ranges in normal mode and
enforces the RFC 5737 rule in LAB_MODE.
"""

from __future__ import annotations

import re

from .base import Context, register_extractor

IPV4_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")


@register_extractor("ipv4", order=40, description="IPv4 addresses in free text")
def find_ipv4(text: str, _context: Context):
    yield from IPV4_RE.findall(text)
