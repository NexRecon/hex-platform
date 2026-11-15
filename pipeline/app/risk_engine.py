"""Business risk scoring.

Severity answers "how bad is this kind of event?". Risk answers "how bad is it
for US?" — which depends on whether the event touches an asset we monitor.
A critical leak about a company we have nothing to do with is noise; a medium
leak naming our own VPN domain is an incident.

Score (0-100) = (severity weight * asset relevance + tag modifiers)
              * confidence factor

WHY RELEVANCE MULTIPLIES INSTEAD OF ADDING
------------------------------------------
It used to be an additive bonus: severity + 40 for a domain match. That looked
reasonable and was quietly broken, because medium severity is already 45 and
45 + 40 = 85 -- the critical threshold -- before a single tag was counted. Every
event touching a monitored domain came out critical, so when five hundred
customer records arrived, nothing separated them from the one employee VPN
credential. A scale that says everything is critical says nothing.

Multiplying keeps the two questions independent: severity decides the band,
relevance decides how much of it applies to us. An event we have nothing to do
with keeps a fraction of its severity (it is still intel, just not ours).
"""

from __future__ import annotations

from typing import Any

from .logger import get_logger
from .schema import SEVERITY_WEIGHT, CanonicalEvent

logger = get_logger(__name__)

RISK_LEVELS = (
    (85, "critical"),
    (65, "high"),
    (40, "medium"),
    (15, "low"),
    (0, "info"),
)

TAG_MODIFIERS = {
    # Whose account is exposed. Without this, every leak touching a monitored
    # domain lands in the same band: five hundred customer passwords for a
    # public shop would score like one employee VPN credential, and the scale
    # stops being useful exactly when there is a lot to triage.
    "category:employees": 12,      # a corporate account is open
    "category:third_parties": 2,   # a supplier's account, our exposure is indirect
    "category:customers": -12,     # mostly their risk; ours is credential stuffing
    # Whether the credential has actually been seen, or is still an assertion.
    "locked": -3,
    "ransomware": 15,
    "initial-access": 12,
    "credential-leak": 10,
    "infostealer": 10,
    "data-leak": 10,
    "exploit": 8,
    "zero-day": 10,
    "carding": 6,
    "pii": 6,
    "corporate-email": 4,
    "possible-dga": 3,
    "suspicious-tld": 2,
    "unmapped-source": -5,
}

# How much of the event's severity actually applies to us, by how strong the
# evidence is that it concerns our estate. Our VPN domain appearing in a
# stealer log is certain; our brand name appearing in a paste is a mention.
ASSET_RELEVANCE = {
    "domains": 1.0,
    "ips": 1.0,
    "emails": 1.0,
    "cves": 0.9,
    "brands": 0.7,
    "keywords": 0.6,
}

# Nothing of ours is named. Still worth keeping and searchable, but it is not
# our incident -- it must not compete with events that are.
NO_MATCH_RELEVANCE = 0.35

# Tags nudge; they must not carry an event a whole band on their own. The cap
# matters more than the individual numbers: on one leakradar record
# 'credential-leak', 'infostealer' and 'corporate-email' all fire at once and
# would otherwise pay 24 points for the single fact that severity already
# encodes.
TAG_BONUS_RANGE = (-12, 12)


class RiskEngine:
    """Assets are loaded once at startup from config/assets.json."""

    def __init__(self, assets: dict[str, Any] | None = None) -> None:
        assets = assets or {}
        self.domains = {str(d).lower().lstrip("*.") for d in assets.get("domains", [])}
        self.ips = {str(i).strip() for i in assets.get("ips", [])}
        self.emails = {str(e).lower() for e in assets.get("emails", [])}
        self.keywords = {str(k).lower() for k in assets.get("keywords", [])}
        self.brands = {str(b).lower() for b in assets.get("brands", [])}
        self.cves = {str(c).upper() for c in assets.get("cves", [])}
        self.total_assets = sum(
            len(x) for x in (self.domains, self.ips, self.emails, self.keywords, self.brands, self.cves)
        )
        logger.info("risk engine loaded", extra={"monitored_assets": self.total_assets})

    # --- matching -----------------------------------------------------------

    def _match_domain(self, value: str) -> str | None:
        value = value.lower().rstrip(".")
        for asset in self.domains:
            if value == asset or value.endswith("." + asset):
                return asset
        return None

    def match_assets(self, event: CanonicalEvent) -> tuple[list[str], float, list[str]]:
        """Returns (matched assets, relevance, human-readable reasons).

        Relevance is the STRONGEST evidence found, not the sum: ten mentions of
        our brand do not make an event more ours than our VPN domain appearing
        once.
        """
        matched: list[str] = []
        reasons: list[str] = []
        relevance = 0.0

        for observable in event.observables:
            if observable.type in ("domain", "url", "onion"):
                host = observable.value.lower()
                if observable.type == "url":
                    host = host.split("//")[-1].split("/")[0].split(":")[0]
                hit = self._match_domain(host)
                if hit and hit not in matched:
                    matched.append(hit)
                    relevance = max(relevance, ASSET_RELEVANCE["domains"])
                    reasons.append(f"monitored domain '{hit}' appears in the event")

            elif observable.type in ("ipv4", "ipv6") and observable.value in self.ips:
                if observable.value not in matched:
                    matched.append(observable.value)
                    relevance = max(relevance, ASSET_RELEVANCE["ips"])
                    reasons.append(f"monitored IP '{observable.value}' appears in the event")

            elif observable.type == "email":
                value = observable.value.lower()
                domain = value.split("@", 1)[-1]
                hit = value if value in self.emails else self._match_domain(domain)
                if hit and hit not in matched:
                    matched.append(hit)
                    relevance = max(relevance, ASSET_RELEVANCE["emails"])
                    reasons.append(f"corporate address '{observable.value}' exposed")

            elif observable.type == "cve" and observable.value.upper() in self.cves:
                if observable.value not in matched:
                    matched.append(observable.value)
                    relevance = max(relevance, ASSET_RELEVANCE["cves"])
                    reasons.append(f"CVE '{observable.value}' affects a monitored product")

        text = f"{event.title} {event.description}".lower()
        for brand in self.brands:
            if brand and brand in text and brand not in matched:
                matched.append(brand)
                relevance = max(relevance, ASSET_RELEVANCE["brands"])
                reasons.append(f"brand '{brand}' mentioned")
        for keyword in self.keywords:
            if keyword and keyword in text and keyword not in matched:
                matched.append(keyword)
                relevance = max(relevance, ASSET_RELEVANCE["keywords"])
                reasons.append(f"watched keyword '{keyword}' mentioned")

        if not matched:
            relevance = NO_MATCH_RELEVANCE
            reasons.append("nothing of ours is named in this event")

        return matched, relevance, reasons

    # --- scoring ------------------------------------------------------------

    def score(self, event: CanonicalEvent) -> CanonicalEvent:
        base = SEVERITY_WEIGHT.get(event.severity, 45)
        reasons = [f"severity '{event.severity}' = {base}"]

        matched, relevance, asset_reasons = self.match_assets(event)
        reasons.extend(asset_reasons)

        applicable = base * relevance
        if relevance != 1.0:
            reasons.append(f"relevance x{relevance:g} -> {applicable:.0f}")

        tag_bonus = 0
        for tag in event.tags:
            modifier = TAG_MODIFIERS.get(tag)
            if modifier:
                tag_bonus += modifier
                reasons.append(f"tag '{tag}' {modifier:+d}")
        low, high = TAG_BONUS_RANGE
        capped = max(low, min(high, tag_bonus))
        if capped != tag_bonus:
            reasons.append(f"tag total {tag_bonus:+d} capped to {capped:+d}")
        tag_bonus = capped

        raw_score = applicable + tag_bonus

        # An unconfirmed report should not outrank a confirmed one.
        confidence_factor = 0.6 + 0.4 * (event.confidence / 100)
        final = int(round(raw_score * confidence_factor))
        final = max(0, min(100, final))

        # THE 40/MEDIUM FLOOR WAS HERE. It is gone, deliberately.
        #
        # It read: if matched and final < 40: final = 40. The intent was right
        # -- something touching our estate must not be filtered away as noise.
        # The mechanism was wrong, in two ways.
        #
        # It destroyed the distinction it was trying to protect. A passing
        # mention of our brand and a confirmed credential for our VPN domain
        # both landed at >= 40, so in any list sorted by score they became the
        # same thing. The floor made "it concerns us" unreadable at exactly the
        # moment there was a lot to triage.
        #
        # And it put a safety rail in the wrong place. "Do not drop this" is a
        # statement about PUBLISHING, not about severity. It now lives where it
        # belongs: pipeline/app/main.py and connector/app/main.py refuse to drop
        # an event whose assessment.asset_applicability is confirmed or
        # probable, or whose severity could not be determined -- whatever any
        # numeric threshold says. A threshold can no longer silently delete our
        # own asset matches, which is what the floor was really guarding.
        #
        # "It concerns us" is now assessment.asset_applicability: a field, not
        # a number that has to be propped up.
        level = next(name for threshold, name in RISK_LEVELS if final >= threshold)

        event.risk.score = final
        event.risk.level = level
        event.risk.matched_assets = matched
        event.risk.reasons = reasons
        if matched:
            event.add_tag("asset-match")
        event.add_tag(f"risk:{level}")
        return event
