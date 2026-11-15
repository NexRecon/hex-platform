"""Duplicate suppression.

Collectors re-crawl the same pages constantly; without this, OpenCTI fills up
with the same leak a hundred times. We build a stable fingerprint from the
event's identity (source + type + observables + title) and remember it in
MongoDB with a TTL index. If Mongo is unavailable we fall back to an in-memory
LRU so the pipeline keeps running (degraded, not down).
"""

from __future__ import annotations

import hashlib
from collections import OrderedDict
from datetime import datetime, timedelta, timezone
from typing import Any

from .logger import get_logger
from .schema import CanonicalEvent

logger = get_logger(__name__)


def compute_hash(event: CanonicalEvent) -> str:
    """Stable fingerprint. Same content from the same source = same hash."""
    observables = sorted(f"{o.type}:{o.value.lower()}" for o in event.observables)
    parts = [
        event.source.lower(),
        event.event_type.lower(),
        "|".join(observables),
        (event.url or "").strip().lower(),
        (event.title or "").strip().lower()[:200],
    ]
    return hashlib.sha256("||".join(parts).encode("utf-8")).hexdigest()


class Deduplicator:
    def __init__(self, storage: Any = None, ttl_days: int = 30, memory_size: int = 50_000) -> None:
        self.storage = storage
        self.ttl_days = ttl_days
        self._memory: OrderedDict[str, datetime] = OrderedDict()
        self._memory_size = memory_size
        self.stats = {"seen": 0, "duplicates": 0, "memory_fallbacks": 0}

    # --- in-memory fallback -------------------------------------------------

    def _memory_check(self, digest: str) -> bool:
        now = datetime.now(timezone.utc)
        cutoff = now - timedelta(days=self.ttl_days)
        previous = self._memory.get(digest)
        if previous and previous > cutoff:
            self._memory.move_to_end(digest)
            return True
        self._memory[digest] = now
        self._memory.move_to_end(digest)
        while len(self._memory) > self._memory_size:
            self._memory.popitem(last=False)
        return False

    # --- public API ---------------------------------------------------------

    def is_duplicate(self, event: CanonicalEvent) -> bool:
        """Mark the event with its hash and report whether we have seen it."""
        digest = event.dedup_hash or compute_hash(event)
        event.dedup_hash = digest
        self.stats["seen"] += 1

        duplicate: bool
        if self.storage is not None and getattr(self.storage, "mongo_available", False):
            try:
                duplicate = self.storage.seen_before(digest, ttl_days=self.ttl_days)
            except Exception as exc:  # noqa: BLE001 - never let dedup kill the worker
                logger.warning("dedup store unavailable, using memory", extra={"error": str(exc)})
                self.stats["memory_fallbacks"] += 1
                duplicate = self._memory_check(digest)
        else:
            duplicate = self._memory_check(digest)

        if duplicate:
            self.stats["duplicates"] += 1
            logger.debug("duplicate event dropped", extra={"dedup_hash": digest, "source": event.source})
        return duplicate

    def forget(self, event: CanonicalEvent) -> None:
        """Roll back the mark set by is_duplicate().

        Call this when the event did not make it to the next stage, so that a
        redelivery gets a fresh verdict instead of being silently swallowed as
        a duplicate of the attempt that failed.
        """
        digest = event.dedup_hash or compute_hash(event)
        self._memory.pop(digest, None)
        if self.storage is not None and getattr(self.storage, "mongo_available", False):
            try:
                self.storage.forget(digest)
            except Exception as exc:  # noqa: BLE001
                logger.warning("could not roll back dedup record", extra={"error": str(exc)})
