"""Canonical Schema — the internal data format of the platform.

Every collector speaks its own language; after normalizer.py everything in
the platform is a CanonicalEvent. The OpenCTI connector converts this (and
only this) into STIX, so adding a new source never touches the connector.
"""

from __future__ import annotations

import uuid
from dataclasses import dataclass, field, asdict
from datetime import datetime, timezone
from typing import Any

SCHEMA_VERSION = "1.0"

# --- controlled vocabularies -------------------------------------------------

EVENT_TYPES = {
    "credential_leak",
    "data_leak",
    "ransomware_post",
    "market_listing",
    "forum_post",
    "paste",
    "onion_service",
    "domain_mention",
    "vulnerability_mention",
    "other",
}

OBSERVABLE_TYPES = {
    "ipv4",
    "ipv6",
    "domain",
    "url",
    "onion",
    "email",
    "md5",
    "sha1",
    "sha256",
    "btc_address",
    "cve",
    "username",
    "file_name",
}

SEVERITIES = ("info", "low", "medium", "high", "critical")
SEVERITY_WEIGHT = {"info": 0, "low": 20, "medium": 45, "high": 70, "critical": 90}


def now_iso() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


@dataclass
class Observable:
    """A single technical indicator carried by an event."""

    type: str
    value: str
    description: str = ""
    valid: bool = True

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "Observable":
        return cls(
            type=str(data.get("type", "")).strip().lower(),
            value=str(data.get("value", "")).strip(),
            description=str(data.get("description", "")),
            valid=bool(data.get("valid", True)),
        )


@dataclass
class Risk:
    score: int = 0
    level: str = "info"
    matched_assets: list[str] = field(default_factory=list)
    reasons: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class Assessment:
    """The three judgements kept apart, plus what the finding IS.

    risk.score answers all three at once and therefore answers none of them
    usefully. app/assessment.py produces these four fields from a declared
    policy file; its module docstring explains why.

    Defined here rather than in assessment.py so schema.py stays the single
    place the event shape lives, and so assessment.py can import from schema
    without schema importing back.

    The defaults are the cautious ones deliberately: an event nobody assessed
    reads as unknown and needs_verification, never as low and safe to ignore.
    """

    information_type: str = "unknown"
    technical_severity: str = "unknown"
    asset_applicability: str = "unknown"
    handling_priority: str = "needs_verification"
    policy_version: int = 0
    facts: dict[str, Any] = field(default_factory=dict)
    reasons: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "Assessment":
        data = data or {}
        return cls(
            information_type=str(data.get("information_type", "unknown")),
            technical_severity=str(data.get("technical_severity", "unknown")),
            asset_applicability=str(data.get("asset_applicability", "unknown")),
            handling_priority=str(data.get("handling_priority", "needs_verification")),
            policy_version=int(data.get("policy_version", 0) or 0),
            facts=dict(data.get("facts") or {}),
            reasons=[str(r) for r in (data.get("reasons") or [])],
        )


@dataclass
class CanonicalEvent:
    source: str
    event_type: str = "other"
    id: str = field(default_factory=lambda: str(uuid.uuid4()))
    schema_version: str = SCHEMA_VERSION

    title: str = ""
    description: str = ""
    url: str = ""

    observables: list[Observable] = field(default_factory=list)
    tags: list[str] = field(default_factory=list)

    severity: str = "medium"
    confidence: int = 50

    observed_at: str = field(default_factory=now_iso)
    ingested_at: str = field(default_factory=now_iso)
    processed_at: str = ""

    risk: Risk = field(default_factory=Risk)
    assessment: Assessment = field(default_factory=Assessment)
    dedup_hash: str = ""
    raw_ref: str = ""
    validation_errors: list[str] = field(default_factory=list)
    meta: dict[str, Any] = field(default_factory=dict)

    # --- serialization ------------------------------------------------------

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "schema_version": self.schema_version,
            "source": self.source,
            "event_type": self.event_type,
            "title": self.title,
            "description": self.description,
            "url": self.url,
            "observables": [o.to_dict() for o in self.observables],
            "tags": sorted(set(self.tags)),
            "severity": self.severity,
            "confidence": self.confidence,
            "observed_at": self.observed_at,
            "ingested_at": self.ingested_at,
            "processed_at": self.processed_at,
            "risk": self.risk.to_dict(),
            "assessment": self.assessment.to_dict(),
            "dedup_hash": self.dedup_hash,
            "raw_ref": self.raw_ref,
            "validation_errors": self.validation_errors,
            "meta": self.meta,
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "CanonicalEvent":
        risk_data = data.get("risk") or {}
        event = cls(
            source=str(data.get("source", "unknown")),
            event_type=str(data.get("event_type", "other")),
            title=str(data.get("title", "")),
            description=str(data.get("description", "")),
            url=str(data.get("url", "")),
            observables=[Observable.from_dict(o) for o in data.get("observables", []) if isinstance(o, dict)],
            tags=[str(t) for t in data.get("tags", [])],
            severity=str(data.get("severity", "medium")),
            confidence=int(data.get("confidence", 50) or 50),
            meta=dict(data.get("meta") or {}),
        )
        if data.get("id"):
            event.id = str(data["id"])
        for key in ("observed_at", "ingested_at", "processed_at", "dedup_hash", "raw_ref"):
            if data.get(key):
                setattr(event, key, str(data[key]))
        event.risk = Risk(
            score=int(risk_data.get("score", 0) or 0),
            level=str(risk_data.get("level", "info")),
            matched_assets=[str(a) for a in risk_data.get("matched_assets", [])],
            reasons=[str(r) for r in risk_data.get("reasons", [])],
        )
        # An event stored before the assessment existed has no block here. It
        # becomes unknown / needs_verification, which is the honest reading:
        # it was never assessed. It must not read as assessed-and-harmless.
        event.assessment = Assessment.from_dict(data.get("assessment") or {})
        return event

    # --- helpers ------------------------------------------------------------

    def add_observable(self, type_: str, value: str, description: str = "") -> None:
        value = (value or "").strip()
        if not value:
            return
        for existing in self.observables:
            if existing.type == type_ and existing.value.lower() == value.lower():
                return
        self.observables.append(Observable(type=type_, value=value, description=description))

    def add_tag(self, tag: str) -> None:
        tag = (tag or "").strip().lower()
        if tag and tag not in self.tags:
            self.tags.append(tag)

    def values_of(self, *types: str) -> list[str]:
        wanted = set(types)
        return [o.value for o in self.observables if o.type in wanted]
