"""Which normalizer handles which source.

Registration is a decorator so adding a source never means editing a dispatch
table: the new module registers itself on import.
"""

from __future__ import annotations

from typing import Any, Callable

from ..schema import CanonicalEvent

Normalizer = Callable[[dict[str, Any]], CanonicalEvent]

_REGISTRY: dict[str, Normalizer] = {}


def register(source: str) -> Callable[[Normalizer], Normalizer]:
    def decorator(func: Normalizer) -> Normalizer:
        _REGISTRY[source.lower()] = func
        return func

    return decorator


def get(source: str) -> Normalizer | None:
    return _REGISTRY.get((source or "").lower())


def known_sources() -> list[str]:
    return sorted(_REGISTRY)


def source_of(raw: dict[str, Any]) -> str:
    """The source name a raw payload claims, however it spells it."""
    return str(raw.get("source") or (raw.get("meta") or {}).get("source") or "unknown").lower()
