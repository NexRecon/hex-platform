"""CVE identifiers. Not indicators of compromise — they describe a weakness in
a product, which is why the connector turns them into Vulnerability objects
rather than Indicators."""

from __future__ import annotations

import re

from .base import Context, register_extractor

CVE_RE = re.compile(r"\bCVE-\d{4}-\d{4,7}\b", re.IGNORECASE)


@register_extractor("cve", order=60, description="CVE-YYYY-NNNN identifiers")
def find_cves(text: str, _context: Context):
    for match in CVE_RE.findall(text):
        yield match.upper()
