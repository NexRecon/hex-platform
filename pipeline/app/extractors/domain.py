"""Domain names. Runs LAST on purpose.

A bare domain looks the same as the right half of an email address and as a
.onion service. Running last lets this extractor skip both, so an address is
filed once as the most specific thing it is.

The host inside a URL is deliberately NOT skipped: two events can share a host
while pointing at different pages, and it is the domain that links them in
OpenCTI. So a URL yields both a url observable and a domain observable.

File names are the other trap: 'report.pdf' matches this shape exactly. That is
handled in validator.is_domain via NON_DOMAIN_SUFFIXES.
"""

from __future__ import annotations

import re

from .base import Context, register_extractor

DOMAIN_RE = re.compile(
    r"\b(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,24}\b", re.IGNORECASE
)


@register_extractor("domain", order=80, description="bare domain names (runs last)")
def find_domains(text: str, context: Context):
    email_domains = {value.split("@", 1)[-1] for value in context.get("email", set())}
    onions = context.get("onion", set())

    for match in DOMAIN_RE.findall(text):
        candidate = match.lower().rstrip(".")
        if candidate.endswith(".onion") or candidate in onions:
            continue
        if candidate in email_domains:
            continue
        yield candidate
