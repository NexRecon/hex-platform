"""Separate what a finding IS from the three judgements we make about it.

WHY THIS EXISTS
---------------
`risk.score` is one number answering three different questions at once:

    how bad is this kind of thing?      (technical severity)
    is it ours, and how sure are we?    (applicability)
    what do we do about it, and when?   (handling priority)

Collapsing them means none of the three can be asked on its own, and the
number cannot be explained. "Why is this 52?" has no answer a person can act
on: it is 45 x 0.7 + 10, times 0.84.

The 40/medium floor in risk_engine.py is the clearest symptom. It exists
because a brand mention scoring 18 felt wrong -- "but it touches us!". That is
an APPLICABILITY statement being forced into a PRIORITY number, and the cost
is that a passing mention and a confirmed credential both land on the same
floor. The scale stops separating exactly the two things you most need
separated.

This module produces four independent fields instead. The floor is then not
needed: "it touches us" is carried by asset_applicability, which is a field,
not something a number has to be protected from falling below.

PHASE 1: ADDITIVE ONLY
----------------------
Nothing here changes risk.score, risk.level, or what gets published. The
fields are computed alongside and written to event.assessment. Removing the
floor and switching the publish gates is a later, separate step -- and it must
be one step, because the two publish gates (pipeline min_risk_to_publish and
connector min_risk) filter on the SCORE. Remove the floor while they still
filter on a number and an asset match scoring 31 stops reaching OpenCTI
silently. Both gates are 0 today, which is the only reason that trap has not
fired yet.

unknown IS A VALUE
------------------
"we could not determine the severity" is not "the severity is low", and
"we could not evaluate applicability" is not "it is not ours". Every unknown
routes to needs_verification, which keeps the item visible instead of sorting
it to the bottom. Nothing is dropped for being unknown.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from .cve_catalog import FACT_KEYS, aggregate_facts, scoped_facts, tri_state
from .logger import get_logger
from .schema import Assessment, CanonicalEvent

logger = get_logger(__name__)

# --- vocabularies -----------------------------------------------------------
# Closed sets. A policy file naming anything outside them is rejected at load
# time rather than silently producing an impossible value.

INFORMATION_TYPES = (
    "credential_pair",          # username + password
    "credential_no_password",   # username / email only
    "session_token",            # session, cookie, access key
    "raw_file_block",           # a chunk of a stealer-log archive
    "vulnerability_reference",  # a CVE identifier
    "ransomware_claim",         # a leak-site posting
    "personal_data",
    "internal_file",
    "asset_mention",            # our name appears, nothing more
    "unknown",
)

TECHNICAL_SEVERITIES = ("critical", "high", "medium", "low", "none", "unknown")

# confirmed  an exact identifier of ours is the subject of the finding
# probable   our identifier is present, but not as the subject
# mentioned  only a brand or keyword matched
# none       nothing of ours is named
# unknown    we could not evaluate -- NOT the same as none
ASSET_APPLICABILITY = ("confirmed", "probable", "mentioned", "none", "unknown")

HANDLING_PRIORITIES = ("urgent", "high", "normal", "track", "needs_verification")

# CVSS v3.x / v4.0 bands. v2 is not mapped onto these: its scale means
# something different and converting it silently would invent precision.
CVSS_BANDS = ((9.0, "critical"), (7.0, "high"), (4.0, "medium"), (0.1, "low"), (0.0, "none"))

_VALID_WHEN_KEYS = {"information_type", "technical_severity", "asset_applicability", "facts", "tags_any", "tags_none"}
_VALID_FACTS = {"content_saved", "cvss_available", "kev_listed", "has_password", "locked"}


class PolicyError(ValueError):
    """The policy file is not usable. Raised at load time, never at scoring time."""


# --- policy -----------------------------------------------------------------

def _validate_rule(rule: dict, index: int, kind: str, allowed_outcomes: tuple) -> None:
    where = f"{kind}[{index}] (id={rule.get('id', '?')})"
    if "when" not in rule:
        raise PolicyError(f"{where}: no 'when' clause")
    when = rule["when"]
    if not isinstance(when, dict):
        raise PolicyError(f"{where}: 'when' must be an object")

    unknown_keys = set(when) - _VALID_WHEN_KEYS
    if unknown_keys:
        # The design calls for this explicitly: a policy naming a field that
        # does not exist must be refused, not quietly never matched. A rule
        # that never fires looks identical to a rule that was not needed.
        raise PolicyError(f"{where}: unknown condition key(s) {sorted(unknown_keys)}; valid: {sorted(_VALID_WHEN_KEYS)}")

    if "facts" in when:
        if not isinstance(when["facts"], dict):
            raise PolicyError(f"{where}: 'facts' must be an object")
        bad = set(when["facts"]) - _VALID_FACTS
        if bad:
            raise PolicyError(f"{where}: unknown fact(s) {sorted(bad)}; valid: {sorted(_VALID_FACTS)}")

    for key, vocab in (("information_type", INFORMATION_TYPES),
                       ("technical_severity", TECHNICAL_SEVERITIES),
                       ("asset_applicability", ASSET_APPLICABILITY)):
        if key in when:
            values = when[key]
            if isinstance(values, str):
                values = [values]
            bad = [v for v in values if v not in vocab]
            if bad:
                raise PolicyError(f"{where}: {key} has value(s) not in the vocabulary: {bad}")

    outcome_key = "severity" if kind == "severity_rules" else "priority"
    outcome = rule.get(outcome_key)
    if outcome is None:
        raise PolicyError(f"{where}: no '{outcome_key}'")
    if outcome not in allowed_outcomes:
        raise PolicyError(f"{where}: {outcome_key} '{outcome}' is not one of {list(allowed_outcomes)}")
    if not rule.get("why"):
        # Every judgement has to be explainable. A rule with no reason produces
        # a verdict nobody can defend in a review.
        raise PolicyError(f"{where}: no 'why' - every rule must say why it exists")


class Policy:
    """The declared rules. Loaded and validated once, applied many times."""

    def __init__(self, data: dict[str, Any]):
        self.version = int(data.get("version", 0) or 0)
        self.severity_rules = list(data.get("severity_rules") or [])
        self.priority_rules = list(data.get("priority_rules") or [])
        self.default_priority = str(data.get("default_priority", "needs_verification"))

        if self.default_priority not in HANDLING_PRIORITIES:
            raise PolicyError(f"default_priority '{self.default_priority}' is not a valid priority")
        for i, r in enumerate(self.severity_rules):
            _validate_rule(r, i, "severity_rules", TECHNICAL_SEVERITIES + ("from_cvss",))
        for i, r in enumerate(self.priority_rules):
            _validate_rule(r, i, "priority_rules", HANDLING_PRIORITIES)

    @classmethod
    def load(cls, path: str | Path) -> "Policy":
        p = Path(path)
        if not p.is_file():
            raise PolicyError(f"policy file not found: {p}")
        try:
            data = json.loads(p.read_text(encoding="utf-8-sig"))
        except json.JSONDecodeError as exc:
            raise PolicyError(f"policy file is not valid JSON: {exc}") from exc
        return cls(data)

    def _matches(self, when: dict, facts: dict, info_type: str, severity: str, applicability: str) -> bool:
        def listed(v):
            return [v] if isinstance(v, str) else list(v)

        if "information_type" in when and info_type not in listed(when["information_type"]):
            return False
        if "technical_severity" in when and severity not in listed(when["technical_severity"]):
            return False
        if "asset_applicability" in when and applicability not in listed(when["asset_applicability"]):
            return False
        for name, expected in (when.get("facts") or {}).items():
            # A fact we do not have is not a fact that is false. An absent fact
            # never satisfies a condition, in either direction.
            if name not in facts or facts[name] is None:
                return False
            if bool(facts[name]) != bool(expected):
                return False
        tags = set(facts.get("_tags") or [])
        if "tags_any" in when and not (tags & set(when["tags_any"])):
            return False
        if "tags_none" in when and (tags & set(when["tags_none"])):
            return False
        return True

    def severity_for(self, info_type: str, facts: dict) -> tuple[str, str]:
        for rule in self.severity_rules:
            if self._matches(rule["when"], facts, info_type, "unknown", "unknown"):
                outcome = rule["severity"]
                if outcome == "from_cvss":
                    score = facts.get("cvss_score")
                    band = severity_from_cvss(score)
                    return band, f"{rule['id']}: CVSS {score} -> {band}"
                return outcome, f"{rule['id']}: {rule['why']}"
        return "unknown", "no severity rule matched - left unknown rather than guessed"

    def priority_for(self, info_type: str, severity: str, applicability: str, facts: dict) -> tuple[str, str]:
        for rule in self.priority_rules:
            if self._matches(rule["when"], facts, info_type, severity, applicability):
                return rule["priority"], f"{rule['id']}: {rule['why']}"
        return self.default_priority, "no priority rule matched - defaulted to verification"


def severity_from_cvss(score: Any) -> str:
    """CVSS v3.x/v4.0 base score -> band. Anything unusable stays unknown."""
    try:
        value = float(score)
    except (TypeError, ValueError):
        return "unknown"
    if value < 0 or value > 10:
        return "unknown"
    for threshold, band in CVSS_BANDS:
        if value >= threshold:
            return band
    return "none"


# --- fact extraction --------------------------------------------------------
# Facts are observations, never judgements. Everything here is something the
# event literally says; nothing is inferred about how bad it is.

def information_type_of(event: CanonicalEvent) -> str:
    tags = set(event.tags)
    meta = event.meta or {}

    if "ransomware" in tags or event.event_type == "ransomware":
        return "ransomware_claim"
    if any(o.type == "cve" for o in event.observables):
        return "vulnerability_reference"
    if meta.get("item_type") == "raw" or "raw-file" in tags:
        return "raw_file_block"
    if "session-token" in tags or "token" in tags:
        return "session_token"
    if "credential-leak" in tags or "infostealer" in tags:
        if meta.get("has_password") is True:
            return "credential_pair"
        if meta.get("has_password") is False:
            return "credential_no_password"
        return "credential_pair"
    if "pii" in tags:
        return "personal_data"
    if "data-leak" in tags:
        return "internal_file"
    if event.risk.matched_assets:
        return "asset_mention"
    return "unknown"


def facts_of(event: CanonicalEvent) -> dict[str, Any]:
    meta = event.meta or {}
    facts: dict[str, Any] = {"_tags": sorted(set(event.tags))}

    if "has_password" in meta:
        facts["has_password"] = bool(meta["has_password"])
    locked = "locked" in event.tags
    facts["locked"] = locked
    # "content_saved" is the distinction the leak table turns on: do we hold
    # the evidence, or only an assertion that it exists? A locked record is an
    # assertion. Never the password itself - only whether one was present.
    facts["content_saved"] = not locked

    cves = sorted({o.value.strip().upper() for o in event.observables if o.type == "cve"})
    if cves:
        mapping = scoped_facts(meta, cves)
        facts["cve_facts"] = mapping
        facts.update(aggregate_facts(mapping))
    else:
        facts.update({key: meta[key] for key in FACT_KEYS if key in meta})
        if "cvss_score" not in facts and meta.get("cvss_base_score") is not None:
            facts["cvss_score"] = meta["cvss_base_score"]
    cvss = facts.get("cvss_score")
    if cvss is not None:
        facts["cvss_available"] = severity_from_cvss(cvss) != "unknown"
    elif cves:
        facts["cvss_available"] = False
    if "kev_listed" in facts:
        facts["kev_listed"] = tri_state(facts["kev_listed"])
    return facts


def applicability_of(event: CanonicalEvent) -> tuple[str, str]:
    """How certain is it that this concerns our estate?

    Derived from what the risk engine already matched, but kept as a KIND
    rather than folded into a number. This is the field that replaces the
    40/medium floor: a mention and a confirmed exposure are now different
    values, not two things sharing a floor.
    """
    matched = list(event.risk.matched_assets or [])
    if not matched:
        return "none", "nothing of ours is named"

    exact_types = {"domain", "ipv4", "ipv6", "email", "url"}
    exact = [o for o in event.observables if o.type in exact_types and o.value in matched]
    if exact and any(o.type == "cve" for o in event.observables):
        # Matching the identity of an asset is not a scan result. A CVE plus
        # our domain/IP must not silently confirm the affected product/version.
        return "probable", f"asset {exact[0].value} referenced with a CVE; affected product/version not confirmed"
    if exact:
        return "confirmed", f"exact asset identifier present: {exact[0].value}"

    cve_matched = [o for o in event.observables if o.type == "cve" and o.value in matched]
    if cve_matched:
        # A CVE next to our name is not proof our version is affected. The
        # design is explicit about this: confirming it needs a product and
        # version, or a scan result.
        return "probable", f"CVE {cve_matched[0].value} affects a monitored product; version not confirmed"

    return "mentioned", f"matched by name or keyword only: {matched[0]}"


# --- engine -----------------------------------------------------------------

class AssessmentEngine:
    def __init__(self, policy: Policy):
        self.policy = policy

    @classmethod
    def from_file(cls, path: str | Path) -> "AssessmentEngine":
        return cls(Policy.load(path))

    def assess(self, event: CanonicalEvent) -> Assessment:
        reasons: list[str] = []

        info_type = information_type_of(event)
        reasons.append(f"information type: {info_type}")

        facts = facts_of(event)

        severity, why = self.policy.severity_for(info_type, facts)
        reasons.append(f"technical severity: {severity} ({why})")

        applicability, why = applicability_of(event)
        reasons.append(f"applicability: {applicability} ({why})")

        priority, why = self.policy.priority_for(info_type, severity, applicability, facts)
        reasons.append(f"handling priority: {priority} ({why})")

        public_facts = {k: v for k, v in facts.items() if not k.startswith("_")}
        return Assessment(
            information_type=info_type,
            technical_severity=severity,
            asset_applicability=applicability,
            handling_priority=priority,
            policy_version=self.policy.version,
            facts=public_facts,
            reasons=reasons,
        )
