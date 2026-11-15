"""Regressions for content lost or misrepresented in asset reports."""
import unittest
from unittest.mock import patch

from test_asset_report import blob, entry, event
from asset_report import assets_of, build_asset_view, credential_rows, findings_of, make_asset_pdf
from fpdf import FPDF


def rendered(entries, reveal=True, title=""):
    # Capture the actual strings sent to FPDF while still rendering a real PDF.
    text = []
    cell, multi_cell = FPDF.cell, FPDF.multi_cell
    def capture_cell(self, *args, **kwargs):
        text.append(str(kwargs.get("text", args[2] if len(args) > 2 else "")))
        return cell(self, *args, **kwargs)
    def capture_multi(self, *args, **kwargs):
        text.append(str(kwargs.get("text", args[2] if len(args) > 2 else "")))
        return multi_cell(self, *args, **kwargs)
    with patch.object(FPDF, "cell", capture_cell), patch.object(FPDF, "multi_cell", capture_multi):
        body = make_asset_pdf("2026-09-01", "2026-10-11", entries, reveal, title)
    assert body.startswith(b"%PDF")
    return "\n".join(text)


class SharingRedaction(unittest.TestCase):
    def test_url_userinfo_is_hidden_even_without_a_password_field(self):
        finding = {"username": "alice", "url": "https://alice:URLSECRET@example.com/a"}
        self.assertNotIn("URLSECRET", str(credential_rows(finding, False)))
        self.assertIn("example.com/a", str(credential_rows(finding, False)))

    def test_known_secret_and_encoded_url_are_hidden_in_every_rendered_field(self):
        secret = "S3cret!Value"
        entries = [entry(event(assets=(secret + ".example",)),
                         [blob(password=secret, url="https://u:S3cret%21Value@example.com")]),
                   entry(event(info="mention", title="note " + secret,
                               assets=("example.com",)))]
        hidden = rendered(entries, False, title="scope " + secret)
        self.assertNotIn(secret, hidden)
        self.assertNotIn("S3cret%21Value", hidden)
        shown = rendered(entries, True, title="scope " + secret)
        self.assertIn(secret, shown)
        self.assertIn("S3cret%21Value", shown)


class CveFactIsolation(unittest.TestCase):
    def entries(self, facts=None, meta=None, cves=("CVE-2025-1000", "CVE-2025-2000")):
        return [entry(event(info="vulnerability_reference", facts=facts, meta=meta,
                            observables=[{"type": "cve", "value": c} for c in cves]))]

    def test_event_aggregate_does_not_spill_across_cves(self):
        found = findings_of(self.entries({"cvss_score": 9.8, "kev_listed": True})[0])
        self.assertEqual([f["cvss"] for f in found], [None, None])
        self.assertEqual([f["kev"] for f in found], [None, None])

    def test_assessment_map_carries_each_cves_facts_and_provenance(self):
        facts = {"cve_facts": {
            "CVE-2025-1000": {"cvss_score": 9.8, "kev_listed": True,
                              "cve_facts_source": "snapshot-one", "cve_facts_fetched_at": "2026-01-01",
                              "cve_facts_stale": True, "kev_date_added": "2025-10-01"},
            "CVE-2025-2000": {"cvss_score": 4.0, "kev_listed": False}}}
        found = findings_of(self.entries(facts)[0])
        self.assertEqual([f["cvss"] for f in found], [9.8, 4.0])
        self.assertEqual([f["kev"] for f in found], [True, False])
        text = rendered(self.entries(facts))
        self.assertIn("snapshot-one", text)
        self.assertIn("2026-01-01", text)
        self.assertIn("2025-10-01", text)

    def test_meta_map_used_without_assessment_map(self):
        found = findings_of(self.entries(meta={"cve_facts": {
            "CVE-2025-2000": {"cvss_score": 4.0, "kev_listed": False}}})[0])
        self.assertEqual([f["cvss"] for f in found], [None, 4.0])

    def test_technical_severity_follows_each_cve_score_not_event_aggregate(self):
        found = findings_of(self.entries({"cve_facts": {
            "CVE-2025-1000": {"cvss_score": 9.8},
            "CVE-2025-2000": {"cvss_score": 4.0}}})[0])
        self.assertEqual([f["severity"] for f in found], ["critical", "medium"])

    def test_missing_kev_is_unknown_for_single_cve(self):
        found = findings_of(self.entries(cves=("CVE-2025-1000",))[0])[0]
        self.assertIsNone(found["kev"])

    def test_no_current_time_negative_claim_from_unknown_undated_or_stale_facts(self):
        for facts in ({}, {"kev_listed": False},
                      {"kev_listed": False, "cve_facts_stale": True,
                       "cve_facts_fetched_at": "2025-01-01"}):
            with self.subTest(facts=facts):
                text = rendered(self.entries(facts, cves=("CVE-2025-1000",)))
                self.assertNotIn("ليست في قائمة CISA KEV وقت إصدار التقرير", text)
                self.assertTrue("غير معروفة" in text or "غير متحقق" in text or "2025-01-01" in text)


class UnmatchedAndRepeatedFindings(unittest.TestCase):
    def test_credentials_follow_document_assets_not_combined_event_assets(self):
        parent = blob(user="parent-account", password="ParentSynthetic!1", url="https://example.test")
        parent["classification"] = {"matched_values": ["example.test"]}
        child = blob(user="child-account", password="ChildSynthetic!2", url="https://child.example.test")
        child["id"] = "child-document"
        child["classification"] = {"matched_values": ["child.example.test"]}
        view = build_asset_view([entry(event(assets=("example.test", "child.example.test")), [parent, child])])
        self.assertEqual({a["asset"]: [f["username"] for f in a["credentials"]] for a in view["assets"]},
                         {"example.test": ["parent-account"], "child.example.test": ["child-account"]})

    def test_filtered_parent_document_never_populates_child_heading(self):
        parent = blob(user="parent-account", url="https://example.test")
        parent["classification"] = {"matched_values": ["example.test"]}
        entries = [entry(event(assets=("example.test", "child.example.test")), [parent])]
        self.assertEqual([a["asset"] for a in build_asset_view(entries)["assets"]], ["example.test"])
        self.assertNotIn("child.example.test", rendered(entries))

    def test_explicit_unmatched_document_stays_orphan_with_matched_event(self):
        doc = blob()
        doc["classification"] = {"matched_values": []}
        view = build_asset_view([entry(event(assets=("example.test",)), [doc])])
        self.assertEqual(view["assets"], [])
        self.assertEqual([f["username"] for f in view["orphans"]], ["admin@syriantec.com"])

    def test_legacy_document_without_classification_retains_event_asset_fallback(self):
        found = findings_of(entry(event(assets=("example.test",)), [blob()]))
        self.assertEqual(found[0]["assets"], ["example.test"])

    def test_explicit_unmatched_classification_does_not_resurrect_old_risk_asset(self):
        ev = event(assets=(), info="mention")
        ev["risk"] = {"matched_assets": ["removed.example"]}
        self.assertEqual(assets_of(ev), [])
        self.assertEqual(len(build_asset_view([entry(ev)])["orphans"]), 1)

    def test_legacy_event_without_classification_uses_risk_asset(self):
        ev = {"risk": {"matched_assets": ["legacy.example"]}}
        self.assertEqual(assets_of(ev), ["legacy.example"])

    def test_orphans_count_and_render_every_content_kind(self):
        entries = [entry(event(assets=()), [blob(user="orphan-account", password="orphan-password")]),
                   entry(event(assets=(), info="vulnerability_reference", observables=[
                       {"type": "cve", "value": "CVE-2025-9876"}], facts={"cvss_score": 7.5})),
                   entry(event(assets=(), info="raw_file_block", title="locked-title", tags=["locked"])),
                   entry(event(assets=(), info="mention", title="mention-title"))]
        totals = build_asset_view(entries)["totals"]
        self.assertEqual([totals[k] for k in ("credentials", "with_password", "vulnerabilities", "locked", "mentions")], [1, 1, 1, 1, 1])
        text = rendered(entries)
        for value in ("orphan-account", "orphan-password", "CVE-2025-9876", "7.5", "locked-title", "mention-title"):
            self.assertIn(value, text)

    def test_large_orphan_and_asset_sections_have_no_silent_truncation(self):
        entries = [entry(event(eid=str(i), assets=(), info="mention", title=f"orphan-{i:03}")) for i in range(62)]
        entries += [entry(event(eid=f"m{i}", info="mention", title=f"matched-{i:03}")) for i in range(22)]
        text = rendered(entries)
        self.assertIn("orphan-061", text)
        self.assertIn("matched-021", text)

    def test_multi_asset_summary_counts_findings_once(self):
        totals = build_asset_view([entry(event(assets=("one.example", "two.example")), [blob()])])["totals"]
        self.assertEqual(totals["credentials"], 1)
        self.assertEqual(totals["with_password"], 1)

    def test_shared_evidence_retains_both_assets_without_inflated_summary(self):
        entries = [entry(event(eid="one", assets=("one.example",)), [blob()]),
                   entry(event(eid="two", assets=("two.example",)), [blob()])]
        view = build_asset_view(entries)
        self.assertEqual(view["totals"]["credentials"], 1)
        self.assertEqual([len(a["credentials"]) for a in view["assets"]], [1, 1])

    def test_shared_document_counts_once_within_each_asset(self):
        entries = [entry(event(eid="one", assets=("one.example", "two.example")), [blob()]),
                   entry(event(eid="two", assets=("two.example",)), [blob()])]
        view = build_asset_view(entries)
        self.assertEqual({a["asset"]: len(a["credentials"]) for a in view["assets"]},
                         {"one.example": 1, "two.example": 1})


if __name__ == "__main__":
    unittest.main()
