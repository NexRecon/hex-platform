"""Tests for the CVE catalog and the facts it feeds into assessment.

The bug this guards against is not a crash. It is a rule that exists, reads
correctly, and can never fire -- which is invisible to every unit test that
checks the rule in isolation. `kev_listed` was in the policy and in
facts_of() from the start; nothing wrote it, so an actively exploited
vulnerability was assessed exactly like an unused one.

So the tests below are mostly END TO END on purpose: event in, priority out.
A test that only asserts `cvss_of()` returns 9.8 would have passed happily
for the entire time the feature was dead.
"""

from __future__ import annotations

import json
import os
import tempfile
import unittest

from app import cve_catalog
from app.assessment import AssessmentEngine, facts_of
from app.cve_catalog import CveCatalog
from app.enrichment import enrich
from app.schema import CanonicalEvent, Observable

POLICY = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
                      "config", "assessment_policies.json")


def write_catalog(entries, fetched_at="2099-01-01T00:00:00Z", source="test"):
    handle = tempfile.NamedTemporaryFile("w", suffix=".json", delete=False, encoding="utf-8")
    json.dump({"fetched_at": fetched_at, "source": source, "cves": entries}, handle)
    handle.close()
    return handle.name


def vuln_event(cve="CVE-2021-44228", matched=("CVE-2021-44228",), title="Advisory"):
    event = CanonicalEvent(
        id="evt-cve", source="nvd", title=title,
        observables=[Observable(type="cve", value=cve)],
    )
    event.risk.matched_assets = list(matched)
    return event


class ACatalogNeverGuesses(unittest.TestCase):
    def test_a_cve_not_in_the_catalog_is_unknown_not_safe(self):
        path = write_catalog({"CVE-2021-44228": {"kev_listed": True}})
        catalog = CveCatalog.load(path)
        self.assertIsNone(catalog.is_kev("CVE-1999-0001"),
                          "absent must be None - reporting it as False claims CISA cleared it")
        self.assertIsNone(catalog.cvss_of("CVE-1999-0001"))

    def test_false_means_the_feed_covers_it_and_does_not_list_it(self):
        path = write_catalog({"CVE-2020-1111": {"kev_listed": False}})
        self.assertIs(CveCatalog.load(path).is_kev("CVE-2020-1111"), False)

    def test_a_score_outside_the_cvss_range_is_refused(self):
        path = write_catalog({"CVE-2020-1": {"cvss_score": 44.0},
                              "CVE-2020-2": {"cvss_score": -3}})
        catalog = CveCatalog.load(path)
        self.assertIsNone(catalog.cvss_of("CVE-2020-1"))
        self.assertIsNone(catalog.cvss_of("CVE-2020-2"))

    def test_a_non_numeric_score_is_refused_not_coerced(self):
        path = write_catalog({"CVE-2020-3": {"cvss_score": "critical"}})
        self.assertIsNone(CveCatalog.load(path).cvss_of("CVE-2020-3"))

    def test_lookups_are_case_and_space_insensitive(self):
        path = write_catalog({"CVE-2021-44228": {"cvss_score": 10.0}})
        self.assertEqual(CveCatalog.load(path).cvss_of("  cve-2021-44228 "), 10.0)


class AMissingOrBrokenCatalogIsNotAnError(unittest.TestCase):
    def test_a_missing_file_yields_an_empty_catalog(self):
        catalog = CveCatalog.load("/nonexistent/path.json")
        self.assertEqual(len(catalog), 0)
        self.assertEqual(catalog.facts_for("CVE-2021-44228"), {})

    def test_corrupt_json_yields_an_empty_catalog(self):
        handle = tempfile.NamedTemporaryFile("w", suffix=".json", delete=False)
        handle.write("{not json at all")
        handle.close()
        self.assertEqual(len(CveCatalog.load(handle.name)), 0)

    def test_an_event_still_processes_with_no_catalog(self):
        cve_catalog.reset_cache()
        cve_catalog.DEFAULT_PATH = "/nonexistent/path.json"
        event = enrich(vuln_event())
        self.assertNotIn("kev_listed", event.meta)
        self.assertNotIn("known-exploited", event.tags)


class StalenessIsReportedNotHidden(unittest.TestCase):
    def test_an_old_catalog_is_stale(self):
        path = write_catalog({"CVE-2021-44228": {"kev_listed": True}},
                             fetched_at="2020-01-01T00:00:00Z")
        catalog = CveCatalog.load(path)
        self.assertTrue(catalog.is_stale)
        self.assertTrue(catalog.facts_for("CVE-2021-44228")["cve_facts_stale"])

    def test_a_catalog_with_no_timestamp_is_treated_as_stale(self):
        path = write_catalog({"CVE-2021-44228": {"kev_listed": True}}, fetched_at="")
        self.assertTrue(CveCatalog.load(path).is_stale)

    def test_a_fresh_catalog_sets_no_stale_flag(self):
        path = write_catalog({"CVE-2021-44228": {"kev_listed": True}})
        self.assertNotIn("cve_facts_stale", CveCatalog.load(path).facts_for("CVE-2021-44228"))


class EnrichmentWritesTheFactsThePolicyReads(unittest.TestCase):
    def setUp(self):
        self.path = write_catalog({
            "CVE-2021-44228": {"kev_listed": True, "cvss_score": 10.0, "cvss_version": "3.1",
                               "kev_date_added": "2021-12-10", "kev_ransomware": "Known"},
            "CVE-2022-0001": {"kev_listed": False, "cvss_score": 5.5, "cvss_version": "3.1"},
            "CVE-2023-0002": {"kev_listed": True},
        })
        cve_catalog.reset_cache()
        cve_catalog.DEFAULT_PATH = self.path

    def tearDown(self):
        cve_catalog.reset_cache()

    def test_the_facts_reach_meta(self):
        event = enrich(vuln_event("CVE-2021-44228"))
        self.assertIs(event.meta["kev_listed"], True)
        self.assertEqual(event.meta["cvss_score"], 10.0)
        self.assertEqual(event.meta["kev_date_added"], "2021-12-10")

    def test_facts_of_then_reads_them(self):
        event = enrich(vuln_event("CVE-2021-44228"))
        facts = facts_of(event)
        self.assertIs(facts["kev_listed"], True)
        self.assertIs(facts["cvss_available"], True)
        self.assertEqual(facts["cvss_score"], 10.0)

    def test_an_exploited_cve_is_tagged_so_it_is_searchable(self):
        event = enrich(vuln_event("CVE-2021-44228"))
        self.assertIn("known-exploited", event.tags)
        self.assertIn("cisa-kev", event.tags)
        self.assertIn("kev-ransomware-campaign", event.tags)

    def test_a_cve_the_feed_does_not_list_gets_no_tag(self):
        event = enrich(vuln_event("CVE-2022-0001"))
        self.assertNotIn("known-exploited", event.tags)
        self.assertIs(event.meta["kev_listed"], False)

    def test_provenance_travels_with_the_claim(self):
        event = enrich(vuln_event("CVE-2021-44228"))
        self.assertIn("cve_facts_source", event.meta)
        self.assertIn("cve_facts_fetched_at", event.meta)

    def test_a_score_from_the_source_is_not_overwritten_by_the_catalog(self):
        event = vuln_event("CVE-2021-44228")
        event.meta["cvss_score"] = 7.5      # what the collector asserted
        enrich(event)
        self.assertEqual(event.meta["cvss_score"], 7.5)

    def test_kev_with_no_score_still_sets_the_kev_fact(self):
        event = enrich(vuln_event("CVE-2023-0002"))
        self.assertIs(event.meta["kev_listed"], True)
        self.assertNotIn("cvss_score", event.meta)


class TheRuleCanActuallyFire(unittest.TestCase):
    """The point of the whole exercise.

    Before this work, `applicability_of()` returned `probable` for a CVE match
    and the only KEV rule required `confirmed`, so an actively exploited
    vulnerability on a monitored product could not reach a raised priority by
    any path.
    """

    def setUp(self):
        self.engine = AssessmentEngine.from_file(POLICY)
        self.path = write_catalog({
            "CVE-EXPLOITED-MED": {"kev_listed": True, "cvss_score": 5.0},
            "CVE-EXPLOITED-NOSCORE": {"kev_listed": True},
            "CVE-QUIET-MED": {"kev_listed": False, "cvss_score": 5.0},
        })
        cve_catalog.reset_cache()
        cve_catalog.DEFAULT_PATH = self.path

    def tearDown(self):
        cve_catalog.reset_cache()

    def assess(self, cve):
        event = enrich(vuln_event(cve, matched=(cve,)))
        return self.engine.assess(event)

    def test_an_exploited_medium_outranks_a_quiet_medium(self):
        exploited = self.assess("CVE-EXPLOITED-MED")
        quiet = self.assess("CVE-QUIET-MED")
        self.assertEqual(exploited.handling_priority, "high")
        self.assertEqual(quiet.handling_priority, "needs_verification")
        self.assertNotEqual(exploited.handling_priority, quiet.handling_priority,
                            "this equality was the bug: KEV changed nothing")

    def test_an_exploited_cve_with_no_score_is_not_left_at_needs_verification(self):
        # The most valuable case. Unknown severity used to sink it.
        self.assertEqual(self.assess("CVE-EXPLOITED-NOSCORE").handling_priority, "high")

    def test_the_reason_names_kev_so_the_decision_is_explainable(self):
        reasons = " ".join(self.assess("CVE-EXPLOITED-MED").reasons)
        self.assertIn("CISA", reasons)

    def test_the_fact_is_recorded_on_the_assessment(self):
        self.assertIs(self.assess("CVE-EXPLOITED-MED").facts["kev_listed"], True)

    def test_an_exploited_cve_beside_our_domain_still_needs_version_confirmation(self):
        event = vuln_event("CVE-EXPLOITED-MED", matched=("CVE-EXPLOITED-MED", "syriantec.com"))
        event.observables.append(Observable(type="domain", value="syriantec.com"))
        enrich(event)
        assessed = self.engine.assess(event)
        self.assertEqual(assessed.asset_applicability, "probable")
        self.assertEqual(assessed.handling_priority, "high")

    def test_applicability_is_not_inflated_by_kev(self):
        # KEV raises the PRIORITY. It must never turn an unconfirmed version
        # match into a confirmed one - that would be fabricating certainty.
        self.assertEqual(self.assess("CVE-EXPLOITED-MED").asset_applicability, "probable")


if __name__ == "__main__":
    unittest.main(verbosity=2)
