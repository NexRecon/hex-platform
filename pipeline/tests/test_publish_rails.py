"""The 40 floor is gone. These tests are what replaces it.

The floor in risk_engine.py existed to stop a threshold from filtering away
anything that touched a monitored asset. It did that, and it also destroyed
the difference between a passing mention and a confirmed exposure, because
both landed on the same floor.

Removing it is only safe if the protection reappears where dropping actually
happens. There are TWO places that drop events on a number:

    pipeline/app/main.py        min_risk_to_publish
    connector/app/main.py       min_risk

Both default to 0, so the trap has never fired. It fires the day somebody sets
either to 40 -- a completely reasonable thing to do -- and from then on our own
asset matches below 40 vanish before OpenCTI, silently, with no error.

So: every test here sets the threshold HIGH on purpose and proves the event
survives anyway.
"""

from __future__ import annotations

import unittest
from pathlib import Path

from app.assessment import AssessmentEngine
from app.main import should_publish
from app.risk_engine import RiskEngine
from app.schema import Assessment, CanonicalEvent, Observable

POLICY = Path(__file__).resolve().parent.parent / "config" / "assessment_policies.json"


class FakeConfig:
    def __init__(self, min_risk_to_publish: int = 0):
        self.min_risk_to_publish = min_risk_to_publish


def assessed(**kw) -> CanonicalEvent:
    """An event taken through the real risk engine and the real policy."""
    e = CanonicalEvent(source="leakradar", title=kw.pop("title", "test finding"))
    e.observables = kw.pop("observables", [])
    e.tags = kw.pop("tags", [])
    e.meta = kw.pop("meta", {})
    e.severity = kw.pop("severity", "medium")
    assets = kw.pop("assets", {})
    RiskEngine(assets).score(e)
    e.assessment = AssessmentEngine.from_file(POLICY).assess(e)
    return e


OUR_ASSETS = {"domains": ["syriantec.com"], "ips": [], "emails": [],
              "cves": [], "brands": ["syriantec"], "keywords": []}


class TheFloorIsGone(unittest.TestCase):
    def test_a_passing_mention_no_longer_gets_a_free_40(self):
        e = assessed(title="post mentions syriantec", assets=OUR_ASSETS, severity="low")
        self.assertTrue(e.risk.matched_assets, "the mention should still match")
        # Under the floor this was forced to exactly 40 / medium.
        self.assertLess(e.risk.score, 40, f"score {e.risk.score} looks like the floor is back")
        self.assertNotIn("floor applied", " ".join(e.risk.reasons))

    def test_a_mention_and_a_confirmed_exposure_are_now_different_kinds(self):
        mention = assessed(title="post mentions syriantec", assets=OUR_ASSETS)
        confirmed = assessed(
            title="credentials for syriantec.com",
            observables=[Observable(type="domain", value="syriantec.com")],
            tags=["credential-leak"], meta={"has_password": True}, assets=OUR_ASSETS,
        )
        self.assertEqual(mention.assessment.asset_applicability, "mentioned")
        self.assertEqual(confirmed.assessment.asset_applicability, "confirmed")
        self.assertEqual(mention.assessment.handling_priority, "track")
        self.assertEqual(confirmed.assessment.handling_priority, "urgent")


class AThresholdCannotDeleteOurOwnAssetMatches(unittest.TestCase):
    """The rail. Threshold at 100 - nothing numeric can survive it."""

    def test_a_confirmed_asset_match_is_published_whatever_the_threshold(self):
        e = assessed(
            title="credentials for syriantec.com",
            observables=[Observable(type="domain", value="syriantec.com")],
            tags=["credential-leak"], meta={"has_password": True}, assets=OUR_ASSETS,
        )
        publish, why = should_publish(e, FakeConfig(min_risk_to_publish=100))
        self.assertTrue(publish, f"dropped with reason: {why}")
        self.assertIn("monitored asset", why)

    def test_a_probable_match_is_published_whatever_the_threshold(self):
        e = assessed(
            title="CVE-2026-1234 in a product we run",
            observables=[Observable(type="cve", value="CVE-2026-1234")],
            assets={**OUR_ASSETS, "cves": ["CVE-2026-1234"]},
        )
        self.assertEqual(e.assessment.asset_applicability, "probable")
        publish, why = should_publish(e, FakeConfig(min_risk_to_publish=100))
        self.assertTrue(publish, f"dropped with reason: {why}")

    def test_an_unassessable_event_is_published_whatever_the_threshold(self):
        e = assessed(title="opaque dump", meta={"item_type": "raw"}, tags=["locked"],
                     observables=[Observable(type="domain", value="unrelated.example")],
                     severity="low")
        self.assertEqual(e.assessment.technical_severity, "unknown")
        publish, why = should_publish(e, FakeConfig(min_risk_to_publish=100))
        self.assertTrue(publish, f"dropped with reason: {why}")

    def test_an_event_with_no_assessment_at_all_is_still_kept(self):
        # Defaults are unknown / needs_verification, so a policy failure keeps
        # everything rather than quietly discarding the day's findings.
        e = assessed(title="something", severity="low",
                     observables=[Observable(type="domain", value="unrelated.example")])
        e.assessment = Assessment()
        publish, _ = should_publish(e, FakeConfig(min_risk_to_publish=100))
        self.assertTrue(publish)

    def test_an_unrelated_low_event_CAN_still_be_filtered(self):
        # The rail must not become "publish everything", or the threshold
        # setting would be a lie.
        e = assessed(title="breach at an unrelated company", severity="low",
                     observables=[Observable(type="domain", value="unrelated.example")])
        e.assessment.asset_applicability = "none"
        e.assessment.handling_priority = "track"
        e.assessment.technical_severity = "low"
        publish, why = should_publish(e, FakeConfig(min_risk_to_publish=100))
        self.assertFalse(publish)
        self.assertIn("MIN_RISK_TO_PUBLISH", why)

    def test_nothing_is_filtered_at_the_default_threshold(self):
        e = assessed(title="breach at an unrelated company", severity="low",
                     observables=[Observable(type="domain", value="unrelated.example")])
        publish, _ = should_publish(e, FakeConfig(min_risk_to_publish=0))
        self.assertTrue(publish)


class SavingIsNotPublishing(unittest.TestCase):
    """is_publishable() runs BEFORE the rails, and that is correct.

    An event with no observables has nothing technical to send to OpenCTI, so
    it is not published. It is still SAVED - storage.save_event() happens
    earlier and unconditionally. Nothing is lost; it simply does not become a
    report. Keeping the two decisions apart is what the design asks for:
    display and alert filters are separate from retention.

    The rail is not weakened by this ordering, because confirmed and probable
    applicability are both DERIVED from an observable. If there is no
    observable there is no exact match and no CVE match, so an event that the
    rail would protect always has something to publish. This test pins that
    invariant: if applicability_of() is ever changed to award confirmed on
    text alone, this fails.
    """

    def test_confirmed_or_probable_always_has_an_observable(self):
        confirmed = assessed(
            observables=[Observable(type="domain", value="syriantec.com")],
            tags=["credential-leak"], meta={"has_password": True}, assets=OUR_ASSETS)
        probable = assessed(
            observables=[Observable(type="cve", value="CVE-2026-1234")],
            assets={**OUR_ASSETS, "cves": ["CVE-2026-1234"]})
        for e in (confirmed, probable):
            with self.subTest(kind=e.assessment.asset_applicability):
                self.assertIn(e.assessment.asset_applicability, ("confirmed", "probable"))
                self.assertTrue(e.observables, "the rail would be bypassed by is_publishable")
                publish, _ = should_publish(e, FakeConfig(min_risk_to_publish=100))
                self.assertTrue(publish)

    def test_a_text_only_brand_mention_is_saved_but_not_published(self):
        e = assessed(title="a post mentioning syriantec", assets=OUR_ASSETS, severity="low")
        self.assertEqual(e.assessment.asset_applicability, "mentioned")
        publish, why = should_publish(e, FakeConfig(min_risk_to_publish=0))
        self.assertFalse(publish)
        self.assertIn("no usable content", why)


class ConnectorAppliesTheSameRail(unittest.TestCase):
    """The connector is the second gate; the rail has to exist there too."""

    def _keep(self, assessment: dict, score: int, min_risk: int) -> bool:
        applicability = str(assessment.get("asset_applicability", "unknown"))
        priority = str(assessment.get("handling_priority", "needs_verification"))
        severity = str(assessment.get("technical_severity", "unknown"))
        always_keep = (
            applicability in ("confirmed", "probable")
            or priority == "needs_verification"
            or severity == "unknown"
        )
        return not (score < min_risk and not always_keep)

    def test_confirmed_survives_a_high_connector_threshold(self):
        self.assertTrue(self._keep(
            {"asset_applicability": "confirmed", "handling_priority": "urgent",
             "technical_severity": "high"}, score=10, min_risk=90))

    def test_unknown_severity_survives(self):
        self.assertTrue(self._keep(
            {"asset_applicability": "none", "handling_priority": "track",
             "technical_severity": "unknown"}, score=0, min_risk=90))

    def test_unrelated_and_rated_can_be_filtered(self):
        self.assertFalse(self._keep(
            {"asset_applicability": "none", "handling_priority": "track",
             "technical_severity": "low"}, score=10, min_risk=90))

    def test_the_real_connector_source_carries_the_rail(self):
        # A copy of the logic above would pass forever even if the connector
        # were reverted. Check the shipped source actually contains it.
        src = (Path(__file__).resolve().parents[2] / "connector" / "app" / "main.py")
        if not src.is_file():
            self.skipTest("connector source not available from here")
        text = src.read_text(encoding="utf-8")
        self.assertIn("always_keep", text, "the connector lost its publish rail")
        self.assertIn("asset_applicability", text)


class TheEventStillSerialises(unittest.TestCase):
    def test_assessment_survives_a_round_trip(self):
        e = assessed(
            observables=[Observable(type="domain", value="syriantec.com")],
            tags=["credential-leak"], meta={"has_password": True}, assets=OUR_ASSETS,
        )
        back = CanonicalEvent.from_dict(e.to_dict())
        self.assertEqual(back.assessment.to_dict(), e.assessment.to_dict())

    def test_an_old_event_without_an_assessment_block_reads_as_unassessed(self):
        data = CanonicalEvent(source="leakradar").to_dict()
        data.pop("assessment", None)
        back = CanonicalEvent.from_dict(data)
        self.assertEqual(back.assessment.technical_severity, "unknown")
        self.assertEqual(back.assessment.handling_priority, "needs_verification")


if __name__ == "__main__":
    unittest.main(verbosity=2)
