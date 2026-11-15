"""Email addresses.

Runs before the domain extractor so that the domain half of an address is not
also filed as a standalone domain observable.
"""

from __future__ import annotations

import re

from .base import Context, register_extractor

EMAIL_RE = re.compile(r"\b[\w.+-]{1,64}@[\w-]+(?:\.[\w-]+)+\b")


@register_extractor("email", order=30, description="email addresses in free text")
def find_emails(text: str, _context: Context):
    for match in EMAIL_RE.findall(text):
        yield match.lower()
