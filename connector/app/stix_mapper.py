"""Canonical Schema -> STIX 2.1 bundle.

This module is deliberately pure: it imports stix2 and pycti's ID helpers, but
never the connector helper, so it can be unit-tested with no OpenCTI running.

What each event becomes:

    Observable      -> a STIX Cyber Observable (SCO)   e.g. IPv4-Addr, Domain-Name
    Observable      -> an Indicator with a STIX pattern, linked 'based-on' to the SCO
    CVE             -> a Vulnerability (SDO), no indicator
    the event       -> a Report tying every object together
    event.source    -> an Identity (organization) used as created_by_ref
    tags            -> labels
    risk.score      -> x_opencti_score  (drives the score column in OpenCTI)
    risk.reasons    -> the report description, so an analyst sees WHY it scored

Deterministic IDs come from pycti's generate_id helpers, so re-sending the same
event updates the same entity in OpenCTI instead of duplicating it.
"""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any

import stix2
from pycti import (
    CustomObservableCryptocurrencyWallet,
    Identity,
    Indicator,
    Report,
    StixCoreRelationship,
    Vulnerability,
)

# --- observable type -> (SCO builder, STIX pattern, OpenCTI observable name) ---

OBSERVABLE_TYPE_TO_STIX = {
    "ipv4": "IPv4-Addr",
    "ipv6": "IPv6-Addr",
    "domain": "Domain-Name",
    "onion": "Domain-Name",
    "url": "Url",
    "email": "Email-Addr",
    "md5": "StixFile",
    "sha1": "StixFile",
    "sha256": "StixFile",
    "username": "User-Account",
    "btc_address": "Cryptocurrency-Wallet",
    "file_name": "StixFile",
}

TLP_MARKINGS = {
    "clear": stix2.TLP_WHITE,
    "white": stix2.TLP_WHITE,
    "green": stix2.TLP_GREEN,
    "amber": stix2.TLP_AMBER,
    "red": stix2.TLP_RED,
}


def _escape(value: str) -> str:
    """Escape a value for use inside a STIX pattern string literal."""
    return value.replace("\\", "\\\\").replace("'", "\\'")


def _iso(value: str) -> datetime:
    """Canonical events carry ISO strings; STIX wants datetimes."""
    if not value:
        return datetime.now(timezone.utc)
    text = value.strip()
    if text.endswith("Z"):
        text = text[:-1] + "+00:00"
    try:
        parsed = datetime.fromisoformat(text)
    except ValueError:
        return datetime.now(timezone.utc)
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed.astimezone(timezone.utc)


def build_pattern(obs_type: str, value: str) -> str | None:
    """The STIX pattern an Indicator carries for this observable."""
    safe = _escape(value)
    patterns = {
        "ipv4": f"[ipv4-addr:value = '{safe}']",
        "ipv6": f"[ipv6-addr:value = '{safe}']",
        "domain": f"[domain-name:value = '{safe}']",
        "onion": f"[domain-name:value = '{safe}']",
        "url": f"[url:value = '{safe}']",
        "email": f"[email-addr:value = '{safe}']",
        "md5": f"[file:hashes.'MD5' = '{safe}']",
        "sha1": f"[file:hashes.'SHA-1' = '{safe}']",
        "sha256": f"[file:hashes.'SHA-256' = '{safe}']",
        "username": f"[user-account:account_login = '{safe}']",
        "btc_address": f"[cryptocurrency-wallet:value = '{safe}']",
        "file_name": f"[file:name = '{safe}']",
    }
    return patterns.get(obs_type)


def build_observable(
    obs_type: str,
    value: str,
    description: str,
    score: int,
    labels: list[str],
    author_id: str,
    markings: list[str],
) -> Any | None:
    """One canonical observable -> one STIX Cyber Observable."""
    custom = {
        "x_opencti_score": score,
        "x_opencti_created_by_ref": author_id,
        "x_opencti_labels": labels,
    }
    if description:
        custom["x_opencti_description"] = description[:1000]

    common = {"object_marking_refs": markings, "custom_properties": custom}

    if obs_type == "ipv4":
        return stix2.IPv4Address(value=value, **common)
    if obs_type == "ipv6":
        return stix2.IPv6Address(value=value, **common)
    if obs_type in ("domain", "onion"):
        return stix2.DomainName(value=value, **common)
    if obs_type == "url":
        return stix2.URL(value=value, **common)
    if obs_type == "email":
        return stix2.EmailAddress(value=value, **common)
    if obs_type in ("md5", "sha1", "sha256"):
        algo = {"md5": "MD5", "sha1": "SHA-1", "sha256": "SHA-256"}[obs_type]
        return stix2.File(hashes={algo: value}, **common)
    if obs_type == "file_name":
        return stix2.File(name=value, **common)
    if obs_type == "username":
        return stix2.UserAccount(account_login=value, **common)
    if obs_type == "btc_address":
        return CustomObservableCryptocurrencyWallet(value=value, **common)
    return None


class StixMapper:
    def __init__(self, tlp: str = "amber", create_indicators: bool = True) -> None:
        self.marking = TLP_MARKINGS.get((tlp or "amber").lower(), stix2.TLP_AMBER)
        self.create_indicators = create_indicators

    # --- author -------------------------------------------------------------

    def _author(self, source: str) -> Any:
        name = f"{source} (OSINT platform)"
        return stix2.Identity(
            id=Identity.generate_id(name, "organization"),
            name=name,
            identity_class="organization",
            description=f"Events normalized by the OSINT pipeline from source '{source}'.",
        )

    # --- main entry ---------------------------------------------------------

    def build_bundle(self, event: dict[str, Any]) -> str:
        """Canonical event dict -> serialized STIX 2.1 bundle."""
        source = str(event.get("source", "unknown"))
        risk = event.get("risk") or {}
        score = int(risk.get("score", 0) or 0)
        confidence = int(event.get("confidence", 50) or 50)
        labels = [str(t) for t in event.get("tags", [])]

        # Labels, so the four judgements are filterable in the OpenCTI UI
        # rather than buried in the description. Prefixed and namespaced so
        # they sort together and cannot collide with a source's own tags.
        assessment = event.get("assessment") or {}
        for key, prefix in (("handling_priority", "priority"),
                            ("asset_applicability", "applies"),
                            ("technical_severity", "severity"),
                            ("information_type", "type")):
            value = assessment.get(key)
            if value:
                label = f"{prefix}:{value}"
                if label not in labels:
                    labels.append(label)

        observed_at = _iso(str(event.get("observed_at", "")))

        author = self._author(source)
        markings = [self.marking.id]
        objects: list[Any] = [author, self.marking]
        referenced: list[str] = []

        for observable in event.get("observables", []) or []:
            if not isinstance(observable, dict):
                continue
            obs_type = str(observable.get("type", "")).lower()
            value = str(observable.get("value", "")).strip()
            if not value:
                continue
            description = str(observable.get("description", ""))

            # CVEs are vulnerabilities, not indicators of compromise.
            if obs_type == "cve":
                vulnerability = stix2.Vulnerability(
                    id=Vulnerability.generate_id(value.upper()),
                    name=value.upper(),
                    created_by_ref=author.id,
                    object_marking_refs=markings,
                    labels=labels or None,
                )
                objects.append(vulnerability)
                referenced.append(vulnerability.id)
                continue

            sco = build_observable(
                obs_type, value, description, score, labels, author.id, markings
            )
            if sco is None:
                continue
            objects.append(sco)
            referenced.append(sco.id)

            if not self.create_indicators:
                continue
            pattern = build_pattern(obs_type, value)
            if not pattern:
                continue

            indicator = stix2.Indicator(
                id=Indicator.generate_id(pattern),
                name=value,
                description=description or f"{obs_type} seen in a {event.get('event_type', 'event')} from {source}",
                pattern=pattern,
                pattern_type="stix",
                valid_from=observed_at,
                created=observed_at,
                confidence=confidence,
                labels=labels or None,
                created_by_ref=author.id,
                object_marking_refs=markings,
                custom_properties={
                    "x_opencti_score": score,
                    "x_opencti_main_observable_type": OBSERVABLE_TYPE_TO_STIX.get(obs_type, "Unknown"),
                },
            )
            objects.append(indicator)
            referenced.append(indicator.id)

            relationship = stix2.Relationship(
                id=StixCoreRelationship.generate_id("based-on", indicator.id, sco.id),
                relationship_type="based-on",
                source_ref=indicator.id,
                target_ref=sco.id,
                created_by_ref=author.id,
                object_marking_refs=markings,
                confidence=confidence,
            )
            objects.append(relationship)
            referenced.append(relationship.id)

        # --- the report ties it together ------------------------------------

        name = str(event.get("title") or f"{event.get('event_type', 'event')} from {source}")
        report = stix2.Report(
            id=Report.generate_id(name, observed_at),
            name=name,
            description=self._description(event),
            report_types=[str(event.get("event_type", "other"))],
            published=observed_at,
            created=observed_at,
            confidence=confidence,
            labels=labels or None,
            created_by_ref=author.id,
            object_marking_refs=markings,
            # A report must reference something; the author is the safe floor
            # for an event that produced no observables at all.
            object_refs=referenced or [author.id],
            external_references=self._external_refs(event),
            custom_properties={"x_opencti_score": score},
        )
        objects.append(report)

        return stix2.Bundle(objects=objects, allow_custom=True).serialize()

    # --- helpers ------------------------------------------------------------

    def _description(self, event: dict[str, Any]) -> str:
        risk = event.get("risk") or {}
        assessment = event.get("assessment") or {}
        lines = []
        if event.get("description"):
            lines.append(str(event["description"])[:2000])
            lines.append("")
        lines.append(f"Source: {event.get('source')}")

        # The assessment goes first, because it is the part a reader can act
        # on. Four separate answers beat one blended number: "critical, but we
        # cannot tell whether it is ours" and "low, and it is certainly ours"
        # are different situations that any single score renders identical.
        if assessment:
            lines.append("")
            lines.append("Assessment:")
            lines.append(f"- what it is         : {assessment.get('information_type', 'unknown')}")
            lines.append(f"- technical severity : {assessment.get('technical_severity', 'unknown')}")
            lines.append(f"- applies to us      : {assessment.get('asset_applicability', 'unknown')}")
            lines.append(f"- handling priority  : {assessment.get('handling_priority', 'needs_verification')}")
            if assessment.get("policy_version"):
                lines.append(f"- policy version     : {assessment['policy_version']}")
            for reason in (assessment.get("reasons") or []):
                lines.append(f"    {reason}")
            lines.append("")

        lines.append(f"Risk (legacy score): {risk.get('score', 0)} ({risk.get('level', 'info')})")
        if risk.get("matched_assets"):
            lines.append(f"Monitored assets hit: {', '.join(str(a) for a in risk['matched_assets'])}")
        reasons = risk.get("reasons") or []
        if reasons:
            lines.append("")
            lines.append("Why this score:")
            lines.extend(f"- {reason}" for reason in reasons)
        errors = event.get("validation_errors") or []
        if errors:
            lines.append("")
            lines.append("Values dropped during validation:")
            lines.extend(f"- {err}" for err in errors[:20])
        return "\n".join(lines)

    def _external_refs(self, event: dict[str, Any]) -> list[Any]:
        refs = []
        if event.get("url"):
            refs.append(
                stix2.ExternalReference(
                    source_name=str(event.get("source", "source")),
                    url=str(event["url"]),
                    description="Original location of the event",
                )
            )
        if event.get("raw_ref"):
            refs.append(
                stix2.ExternalReference(
                    source_name="raw-payload",
                    external_id=str(event["raw_ref"]),
                    description="Untouched collector payload archived in MinIO",
                )
            )
        if event.get("id"):
            from urllib.parse import quote
            refs.append(stix2.ExternalReference(
                source_name='protected-evidence-review',
                url='http://127.0.0.1:8090/?event=' + quote(str(event['id']), safe=''),
                description='Authenticated local evidence, classification and period reports',
            ))
            refs.append(
                stix2.ExternalReference(
                    source_name="pipeline-event-id",
                    external_id=str(event["id"]),
                    description="Event id in the platform's MongoDB",
                )
            )
        return refs
