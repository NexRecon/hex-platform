"""Tests for the four-field assessment.

Two things are being proved here.

1. The policy file is a contract, not a suggestion: a rule naming a field that
   does not exist must be REFUSED at load time. A rule that never fires looks
   exactly like a rule nobody needed, and that is how a policy rots silently.

2. The thing the 40/medium floor was hiding: a passing brand mention and a
   confirmed credential exposure must come out as different KINDS, not as two
   scores that happen to share a floor.
"""

from __future__ import annotations

import json
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory

from app.assessment import (
    Assessment,
    AssessmentEngine,
    Policy,
    PolicyError,
    applicability_of,
    information_type_of,
    severity_from_cvss,
)
from app.schema import CanonicalEvent, Observable

POLICY_PATH = Path(__file__).resolve().parent.parent / "config" / "assessment_policies.json"


def engine() -> AssessmentEngine:
    return AssessmentEngine.from_file(POLICY_PATH)


def event(**kw) -> CanonicalEvent:
    e = CanonicalEvent(source=kw.pop("source", "leakradar"))
    for key, value in kw.items():
        if key == "observables":
            e.observables = value
        elif key == "matched":
            e.risk.matched_assets = list(value)
        elif key == "meta":
            e.meta = dict(value)
        elif key == "tags":
            e.tags = list(value)
        else:
            setattr(e, key, value)
    return e


class ShippedPolicyIsValid(unittest.TestCase):
    def test_the_policy_we_ship_loads(self):
        p = Policy.load(POLICY_PATH)
        self.assertGreater(p.version, 0)
        self.assertTrue(p.severity_rules)
        self.assertTrue(p.priority_rules)

    def test_every_rule_has_a_reason(self):
        p = Policy.load(POLICY_PATH)
        for rule in p.severity_rules + p.priority_rules:
            self.assertTrue(rule.get("why"), f"rule {rule.get('id')} has no 'why'")


class PolicyRefusesNonsense(unittest.TestCase):
    """Each of these must raise at LOAD time, not produce a wrong verdict later."""

    def _load(self, data):
        with TemporaryDirectory() as tmp:
            p = Path(tmp) / "policy.json"
            p.write_text(json.dumps(data), encoding="utf-8")
            return Policy.load(p)

    def _base(self, **over):
        d = {
            "version": 1,
            "severity_rules": [],
            "priority_rules": [{"id": "x", "when": {}, "priority": "track", "why": "because"}],
            "default_priority": "needs_verification",
        }
        d.update(over)
        return d

    def test_unknown_condition_key_is_refused(self):
        with self.assertRaises(PolicyError) as cm:
            self._load(self._base(priority_rules=[
                {"id": "typo", "when": {"applicability": ["confirmed"]}, "priority": "urgent", "why": "w"}
            ]))
        self.assertIn("unknown condition key", str(cm.exception))

    def test_unknown_fact_is_refused(self):
        with self.assertRaises(PolicyError) as cm:
            self._load(self._base(priority_rules=[
                {"id": "f", "when": {"facts": {"is_very_bad": True}}, "priority": "urgent", "why": "w"}
            ]))
        self.assertIn("unknown fact", str(cm.exception))

    def test_value_outside_the_vocabulary_is_refused(self):
        with self.assertRaises(PolicyError) as cm:
            self._load(self._base(priority_rules=[
                {"id": "v", "when": {"technical_severity": ["catastrophic"]}, "priority": "urgent", "why": "w"}
            ]))
        self.assertIn("vocabulary", str(cm.exception))

    def test_invalid_outcome_is_refused(self):
        with self.assertRaises(PolicyError):
            self._load(self._base(priority_rules=[
                {"id": "o", "when": {}, "priority": "drop_it", "why": "w"}
            ]))

    def test_a_rule_without_why_is_refused(self):
        with self.assertRaises(PolicyError) as cm:
            self._load(self._base(priority_rules=[{"id": "n", "when": {}, "priority": "track"}]))
        self.assertIn("why", str(cm.exception))

    def test_missing_file_is_refused(self):
        with self.assertRaises(PolicyError):
            Policy.load("/nonexistent/policy.json")

    def test_broken_json_is_refused(self):
        with TemporaryDirectory() as tmp:
            p = Path(tmp) / "p.json"
            p.write_text("{not json", encoding="utf-8")
            with self.assertRaises(PolicyError):
                Policy.load(p)


class CvssBands(unittest.TestCase):
    def test_the_published_bands(self):
        for score, band in [(0.0, "none"), (0.1, "low"), (3.9, "low"), (4.0, "medium"),
                            (6.9, "medium"), (7.0, "high"), (8.9, "high"),
                            (9.0, "critical"), (10.0, "critical")]:
            self.assertEqual(severity_from_cvss(score), band, f"score {score}")

    def test_unusable_values_stay_unknown_not_low(self):
        # A missing score is not a score of zero. Treating it as "none" would
        # file an unrated vulnerability as harmless.
        for bad in (None, "", "n/a", -1, 11, [], {}):
            self.assertEqual(severity_from_cvss(bad), "unknown", f"value {bad!r}")


class ApplicabilityIsAKindNotAScore(unittest.TestCase):
    """This is the whole point of removing the 40 floor."""

    def test_exact_identifier_is_confirmed(self):
        e = event(observables=[Observable(type="domain", value="syriantec.com")],
                  matched=["syriantec.com"])
        kind, why = applicability_of(e)
        self.assertEqual(kind, "confirmed")
        self.assertIn("syriantec.com", why)

    def test_brand_mention_is_mentioned_not_confirmed(self):
        e = event(matched=["syriantec"])
        kind, _ = applicability_of(e)
        self.assertEqual(kind, "mentioned")

    def test_cve_match_is_probable_not_confirmed(self):
        # A CVE next to our name does not prove our version is affected.
        e = event(observables=[Observable(type="cve", value="CVE-2026-1234")],
                  matched=["CVE-2026-1234"])
        kind, why = applicability_of(e)
        self.assertEqual(kind, "probable")
        self.assertIn("version not confirmed", why)

    def test_nothing_matched_is_none(self):
        self.assertEqual(applicability_of(event())[0], "none")

    def test_a_mention_and_a_confirmed_exposure_are_distinguishable(self):
        # Under the old floor both landed at >= 40/medium and became
        # indistinguishable in any list sorted by score.
        mention = event(matched=["syriantec"], tags=["credential-leak"], meta={"has_password": True})
        confirmed = event(observables=[Observable(type="domain", value="syriantec.com")],
                          matched=["syriantec.com"], tags=["credential-leak"],
                          meta={"has_password": True})
        a = engine().assess(mention)
        b = engine().assess(confirmed)
        self.assertNotEqual(a.handling_priority, b.handling_priority)
        self.assertEqual(a.handling_priority, "track")
        self.assertEqual(b.handling_priority, "urgent")


class UnknownIsNeverSilentlyDowngraded(unittest.TestCase):
    def test_a_raw_file_block_has_unknown_severity(self):
        # A filename like Passwords.txt is a signal, not evidence of content.
        e = event(meta={"item_type": "raw"}, tags=["locked"],
                  observables=[Observable(type="domain", value="syriantec.com")],
                  matched=["syriantec.com"])
        a = engine().assess(e)
        self.assertEqual(a.information_type, "raw_file_block")
        self.assertEqual(a.technical_severity, "unknown")

    def test_unknown_severity_on_our_own_asset_asks_for_verification(self):
        e = event(meta={"item_type": "raw"}, tags=["locked"],
                  observables=[Observable(type="domain", value="syriantec.com")],
                  matched=["syriantec.com"])
        a = engine().assess(e)
        self.assertEqual(a.asset_applicability, "confirmed")
        self.assertEqual(a.handling_priority, "needs_verification")

    def test_a_ransomware_claim_is_a_claim(self):
        e = event(tags=["ransomware"], event_type="ransomware")
        a = engine().assess(e)
        self.assertEqual(a.information_type, "ransomware_claim")
        self.assertEqual(a.technical_severity, "unknown")

    def test_cve_without_a_score_is_unknown_not_low(self):
        e = event(observables=[Observable(type="cve", value="CVE-2026-9999")])
        a = engine().assess(e)
        self.assertEqual(a.information_type, "vulnerability_reference")
        self.assertEqual(a.technical_severity, "unknown")

    def test_cve_with_a_score_uses_it(self):
        e = event(observables=[Observable(type="cve", value="CVE-2026-9999")],
                  meta={"cvss_score": 9.8})
        a = engine().assess(e)
        self.assertEqual(a.technical_severity, "critical")


class KnownExploitationRaisesPriority(unittest.TestCase):
    def test_cvss_8_5_on_a_probable_asset_is_high_not_urgent(self):
        # CVSS answers how severe exploitation would be; it does not prove
        # that the installed product/version is affected.  Keep the 8.5 as
        # technically high while the unconfirmed applicability caps the
        # operational priority at high.
        e = event(observables=[Observable(type="cve", value="CVE-2026-8500")],
                  matched=["CVE-2026-8500"],
                  meta={"cvss_score": 8.5, "kev_listed": True})
        a = engine().assess(e)
        self.assertEqual(a.technical_severity, "high")
        self.assertEqual(a.asset_applicability, "probable")
        self.assertEqual(a.handling_priority, "high")

    def test_cvss_8_5_with_our_domain_does_not_prove_affected_version(self):
        # Domain ownership does not establish vulnerability applicability.
        e = event(observables=[Observable(type="domain", value="syriantec.com"),
                               Observable(type="cve", value="CVE-2026-8500")],
                  matched=["syriantec.com"],
                  meta={"cvss_score": 8.5, "kev_listed": True})
        a = engine().assess(e)
        self.assertEqual(a.technical_severity, "high")
        self.assertEqual(a.asset_applicability, "probable")
        self.assertEqual(a.handling_priority, "high")

    def test_cvss_8_5_confirmed_by_independent_assessment_would_be_urgent(self):
        priority, _ = engine().policy.priority_for(
            "vulnerability_reference", "high", "confirmed", {"kev_listed": True})
        self.assertEqual(priority, "urgent")

    def test_kev_on_a_confirmed_asset_is_urgent(self):
        e = event(observables=[Observable(type="domain", value="syriantec.com")],
                  matched=["syriantec.com"],
                  tags=["credential-leak"],
                  meta={"has_password": True, "kev_listed": True})
        self.assertEqual(engine().assess(e).handling_priority, "urgent")

    def test_an_absent_kev_fact_does_not_satisfy_the_rule(self):
        # Absence of the fact is not proof it is false. The CISA KEV connector
        # writes no label and no attribute, so "not in KEV" is something we
        # must derive - never assume from a missing field.
        e = event(observables=[Observable(type="domain", value="syriantec.com")],
                  matched=["syriantec.com"], tags=["credential-leak"],
                  meta={"has_password": True})
        a = engine().assess(e)
        self.assertNotIn("kev_listed", a.facts)
        self.assertEqual(a.handling_priority, "urgent")  # via severity, not via KEV
        self.assertTrue(any("confirmed-critical-or-high" in r for r in a.reasons))


class LockedRecordsAreAssertionsNotEvidence(unittest.TestCase):
    def test_a_locked_credential_is_medium_not_high(self):
        e = event(tags=["credential-leak", "locked"], meta={"has_password": True},
                  observables=[Observable(type="domain", value="syriantec.com")],
                  matched=["syriantec.com"])
        a = engine().assess(e)
        self.assertFalse(a.facts["content_saved"])
        self.assertEqual(a.technical_severity, "medium")

    def test_an_unlocked_credential_is_high(self):
        e = event(tags=["credential-leak"], meta={"has_password": True},
                  observables=[Observable(type="domain", value="syriantec.com")],
                  matched=["syriantec.com"])
        a = engine().assess(e)
        self.assertTrue(a.facts["content_saved"])
        self.assertEqual(a.technical_severity, "high")


class NoSecretsLeakIntoTheAssessment(unittest.TestCase):
    def test_the_password_itself_never_appears(self):
        e = event(tags=["credential-leak"],
                  meta={"has_password": True, "password": "Zq7!secret", "password_length": 10},
                  observables=[Observable(type="domain", value="syriantec.com")],
                  matched=["syriantec.com"])
        blob = json.dumps(engine().assess(e).to_dict(), ensure_ascii=False)
        self.assertNotIn("Zq7!secret", blob)
        self.assertNotIn("password\":", blob.replace("has_password\":", ""))


class SerializationRoundTrips(unittest.TestCase):
    def test_to_dict_and_back(self):
        e = event(observables=[Observable(type="domain", value="syriantec.com")],
                  matched=["syriantec.com"], tags=["credential-leak"], meta={"has_password": True})
        a = engine().assess(e)
        b = Assessment.from_dict(a.to_dict())
        self.assertEqual(a.to_dict(), b.to_dict())

    def test_from_dict_of_nothing_is_the_safe_default(self):
        a = Assessment.from_dict({})
        self.assertEqual(a.technical_severity, "unknown")
        self.assertEqual(a.asset_applicability, "unknown")
        self.assertEqual(a.handling_priority, "needs_verification")


class InformationTypeIsAFactNotAJudgement(unittest.TestCase):
    def test_types(self):
        cases = [
            (event(tags=["ransomware"]), "ransomware_claim"),
            (event(observables=[Observable(type="cve", value="CVE-2026-1")]), "vulnerability_reference"),
            (event(meta={"item_type": "raw"}), "raw_file_block"),
            (event(tags=["credential-leak"], meta={"has_password": True}), "credential_pair"),
            (event(tags=["credential-leak"], meta={"has_password": False}), "credential_no_password"),
            (event(tags=["pii"]), "personal_data"),
            (event(matched=["syriantec"]), "asset_mention"),
            (event(), "unknown"),
        ]
        for e, expected in cases:
            with self.subTest(expected=expected):
                self.assertEqual(information_type_of(e), expected)


if __name__ == "__main__":
    unittest.main(verbosity=2)
