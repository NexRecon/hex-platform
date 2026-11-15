"""The extraction layer: "what is inside this data?"

Extraction answers a different question from normalization:

    extraction     -> what indicators does this text contain?
    normalization  -> how does this source's shape become our shape?

Keeping them apart means an extractor can be tested on a string with no source,
no event and no pipeline, and a new source can reuse every extractor without
touching any of them.

Each extractor declares:
    type   - the observable type it produces
    order  - extractors run low to high, because later ones depend on earlier
             results (the domain extractor skips hosts already claimed by an
             email or an onion address)
    finder - takes the text and what has been found so far, yields candidates

Every candidate is then put through the platform validator, so extraction obeys
LAB_MODE and rejects malformed values at the point of discovery instead of
handing junk downstream.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Callable, Iterable

from ..validator import keep_ip, validate_observable

# what has been found so far: type -> set of values (lowercased)
Context = dict


@dataclass(frozen=True)
class Extractor:
    type: str
    order: int
    finder: Callable[[str, Context], Iterable[str]]
    description: str = ""


_EXTRACTORS: list[Extractor] = []


def register_extractor(type_: str, order: int, description: str = ""):
    """Decorator used by each extractor module."""

    def decorator(func: Callable[[str, Context], Iterable[str]]):
        _EXTRACTORS.append(
            Extractor(type=type_, order=order, finder=func, description=description)
        )
        _EXTRACTORS.sort(key=lambda e: e.order)
        return func

    return decorator


def registered() -> list[Extractor]:
    """Every extractor, in the order they run."""
    return list(_EXTRACTORS)


def _accept(type_: str, value: str) -> bool:
    """IPs have their own rule (private ranges, LAB_MODE); everything else goes
    through the standard observable validation."""
    if type_ in ("ipv4", "ipv6"):
        return keep_ip(value)
    return validate_observable(type_, value)


def extract(*texts: str) -> list[tuple[str, str]]:
    """Pull every indicator out of free text.

    Returns [(type, value), ...] with duplicates removed, in extractor order.
    """
    blob = "\n".join(t for t in texts if t)
    if not blob.strip():
        return []

    context: Context = {}
    found: list[tuple[str, str]] = []
    seen: set[tuple[str, str]] = set()

    for extractor in _EXTRACTORS:
        bucket = context.setdefault(extractor.type, set())
        for candidate in extractor.finder(blob, context):
            value = (candidate or "").strip()
            if not value or not _accept(extractor.type, value):
                continue
            key = (extractor.type, value.lower())
            if key in seen:
                continue
            seen.add(key)
            bucket.add(value.lower())
            found.append((extractor.type, value))

    return found
