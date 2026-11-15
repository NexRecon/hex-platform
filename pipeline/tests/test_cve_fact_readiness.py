"""Regression coverage for CVE attribution and independent refresh provenance."""
import json
from pathlib import Path
from tempfile import TemporaryDirectory
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from app.assessment import AssessmentEngine, Policy, facts_of
from app.cve_catalog import CveCatalog
from app.enrichment import enrich
from app.schema import CanonicalEvent, Observable
from tools import refresh_cve_catalog as refresh

POLICY = Path(__file__).resolve().parents[1] / "config" / "assessment_policies.json"
A, B, C = "CVE-2021-44228", "CVE-2022-0001", "CVE-2023-0002"
OLD, NEW = "2020-01-01T00:00:00Z", "2099-01-01T00:00:00Z"


def event(*ids, **meta):
    return CanonicalEvent(source="advisory", meta=meta,
                          observables=[Observable(type="cve", value=c) for c in ids])


class PerCveFacts(unittest.TestCase):
    def setUp(self):
        self.catalog = CveCatalog({
            A: {"cvss_score": 5.5, "cvss_version": "3.1", "kev_listed": False},
            B: {"cvss_score": 9.8, "cvss_version": "3.1", "kev_listed": True,
                "kev_date_added": "2022-01-01"},
        }, fetched_at=OLD, source="CISA + NVD")

    def enrich(self, item):
        with patch("app.enrichment.get_catalog", return_value=self.catalog):
            return enrich(item)

    def test_multiple_cves_keep_own_facts_and_order_independent_aggregate(self):
        first = self.enrich(event(A, B, C))
        second = self.enrich(event(C, B, A))
        mapping = first.meta.get("cve_facts", {})
        self.assertEqual(set(mapping), {A, B, C})
        self.assertEqual(mapping[A]["cvss_score"], 5.5)
        self.assertIs(mapping[A]["kev_listed"], False)
        self.assertEqual(mapping[B]["cvss_score"], 9.8)
        self.assertEqual(mapping[B]["kev_date_added"], "2022-01-01")
        self.assertIsNone(mapping[C].get("kev_listed"))
        self.assertNotIn("cvss_score", mapping[C])
        self.assertEqual(first.meta["cvss_score"], 9.8)
        self.assertIs(first.meta["kev_listed"], True)
        self.assertEqual(first.meta["cve_facts"], second.meta["cve_facts"])
        self.assertEqual(first.meta["cvss_score"], second.meta["cvss_score"])

    def test_assessment_keeps_per_cve_provenance_and_version(self):
        assessed = AssessmentEngine.from_file(POLICY).assess(self.enrich(event(A, B)))
        mapping = assessed.facts.get("cve_facts", {})
        self.assertIn(A, mapping)
        self.assertEqual(mapping[A]["cvss_version"], "3.1")
        self.assertEqual(mapping[A]["cve_facts_source"], "CISA + NVD")
        self.assertEqual(mapping[A]["cve_facts_fetched_at"], OLD)
        self.assertIs(mapping[A]["cve_facts_stale"], True)

    def test_unknown_kev_survives_assessment_and_mixed_negative_aggregate(self):
        self.assertIsNone(facts_of(event(C, kev_listed=None)).get("kev_listed"))
        result = facts_of(self.enrich(event(A, C)))
        self.assertIsNone(result.get("kev_listed"))

    def test_unscoped_source_score_cannot_be_assigned_to_multiple_cves(self):
        item = self.enrich(event(A, C, cvss_score=7.5, cvss_version="4.0"))
        mapping = item.meta.get("cve_facts", {})
        self.assertIn(A, mapping)
        self.assertEqual(mapping[A]["cvss_score"], 5.5)
        self.assertNotIn("cvss_score", mapping[C])

    def test_single_distinct_cve_source_score_keeps_own_version_and_provenance(self):
        item = self.enrich(event(A, A.lower(), cvss_score=7.5))
        mapping = item.meta.get("cve_facts", {})
        self.assertEqual(set(mapping), {A})
        self.assertEqual(mapping[A]["cvss_score"], 7.5)
        self.assertNotIn("cvss_version", mapping[A])
        self.assertIn("advisory", mapping[A]["cve_facts_source"])

    def test_explicit_source_mapping_is_canonical_and_preserved(self):
        own = {"cvss_score": 7.1, "cvss_version": "4.0", "kev_listed": None,
               "cve_facts_source": "vendor", "cve_facts_fetched_at": NEW}
        item = self.enrich(event(A, B, cve_facts={A.lower(): own}))
        mapping = item.meta.get("cve_facts", {})
        self.assertIn(A, mapping)
        self.assertEqual(mapping[A]["cvss_score"], 7.1)
        self.assertEqual(mapping[A]["cvss_version"], "4.0")
        self.assertIsNone(mapping[A]["kev_listed"])
        self.assertEqual(mapping[A]["cve_facts_fetched_at"], NEW)

    def test_assessment_reads_explicit_mapping_without_enrichment(self):
        result = facts_of(event(A, B, cve_facts={A: {"cvss_score": 5.5, "kev_listed": False},
                                                B: {"cvss_score": 9.8, "kev_listed": True}}))
        self.assertEqual(result.get("cvss_score"), 9.8)
        self.assertIs(result.get("kev_listed"), True)
        self.assertIn("cve_facts", result)

    def test_catalog_missing_null_or_malformed_kev_is_unknown(self):
        for value in ({}, {"kev_listed": None}, {"kev_listed": "false"}):
            with self.subTest(value=value):
                self.assertIsNone(CveCatalog({A: {"cvss_score": 5.5, **value}}).is_kev(A))

    def test_unknown_kev_does_not_satisfy_a_negative_policy_condition(self):
        policy = Policy({"severity_rules": [{"id": "negative-only", "severity": "low",
                         "why": "test explicit negative", "when": {"facts": {"kev_listed": False}}}]})
        severity, _ = policy.severity_for("vulnerability_reference", {"kev_listed": None})
        self.assertEqual(severity, "unknown")


class RefreshProvenance(unittest.TestCase):
    def test_cvss_only_refresh_cannot_rejuvenate_old_kev_negative(self):
        with TemporaryDirectory() as directory:
            path = str(Path(directory) / "catalog.json")
            Path(path).write_text(json.dumps({"fetched_at": OLD, "source": "CISA KEV",
                                            "cves": {A: {"kev_listed": False}}}), encoding="utf-8")
            args = SimpleNamespace(cves=A, from_mongo=False, refresh_scores=True)
            nvd = {"vulnerabilities": [{"cve": {"id": A, "metrics": {"cvssMetricV31": [
                {"type": "Primary", "cvssData": {"baseScore": 9.8, "version": "3.1"}}]}}}]}
            with patch.object(refresh, "fetch_json", return_value=nvd), \
                    patch.object(refresh.time, "sleep"), patch.object(refresh, "now", return_value=NEW):
                entries, source = refresh.phase_cvss(args, refresh.load_existing(path))
                refresh.write_catalog(path, entries, source)
            facts = CveCatalog.load(path).facts_for(A)
            self.assertIs(facts.get("cve_facts_stale"), True)
            self.assertEqual(facts["cve_facts_fetched_at"], OLD)
            self.assertIs(facts["kev_listed"], False)
            self.assertEqual(facts["cvss_score"], 9.8)

    def test_partial_kev_snapshot_cannot_clear_an_existing_listing(self):
        with TemporaryDirectory() as directory:
            path = Path(directory) / "kev.json"
            path.write_text(json.dumps({"count": 2, "vulnerabilities": [{"cveID": B}]}))
            with self.assertRaises(SystemExit):
                refresh.phase_kev(SimpleNamespace(from_file=str(path)), {A: {"kev_listed": True}})

    def test_complete_snapshot_refreshes_explicit_negative_for_known_scored_cve(self):
        with TemporaryDirectory() as directory:
            path = Path(directory) / "kev.json"
            path.write_text(json.dumps({"count": 1, "vulnerabilities": [{"cveID": B}]}))
            entries, _ = refresh.phase_kev(SimpleNamespace(from_file=str(path)), {A: {"cvss_score": 5.5}})
            self.assertIs(entries[A].get("kev_listed"), False)
            self.assertIs(entries[B]["kev_listed"], True)
            self.assertTrue(entries[A].get("kev_fetched_at"))


if __name__ == "__main__":
    unittest.main()
