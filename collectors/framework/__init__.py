"""Collector framework: one contract, one delivery path, one set of guards.

Collectors return raw records. The ingestion layer owns everything after that.
Every source ships disabled (docs/security.md) and is enabled per collector via
`COLLECTOR_<NAME>_ENABLED=true`.
"""
from .base import Collector, CollectorError
from .extract import extract_iocs, iso_timestamp, refang
from .http import Fetcher
from .safety import EgressBlocked, RateLimiter, check_url, redact, redact_record

__all__ = ["Collector", "CollectorError", "Fetcher", "EgressBlocked", "RateLimiter",
           "check_url", "redact", "redact_record", "extract_iocs", "iso_timestamp",
           "refang"]
