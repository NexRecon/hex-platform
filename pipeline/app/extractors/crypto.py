"""Cryptocurrency wallets. Common in ransom notes and market listings, and one
of the few observables that links otherwise unrelated incidents."""

from __future__ import annotations

import re

from .base import Context, register_extractor

# Legacy (1.. / 3..) and bech32 (bc1..) Bitcoin addresses.
BTC_RE = re.compile(r"\b(?:bc1[a-z0-9]{25,62}|[13][a-km-zA-HJ-NP-Z1-9]{25,34})\b")


@register_extractor("btc_address", order=70, description="Bitcoin wallet addresses")
def find_btc(text: str, _context: Context):
    yield from BTC_RE.findall(text)
