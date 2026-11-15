"""CVE report: filters, honesty about completeness, routes and PDF.

The OpenCTI API is replaced by a small fake that really applies the filters,
ordering and paging it is sent, and that can be told to reject the optional
features (server-side ordering, custom-attribute filters) the way an older
deployment would.  That is what proves the fallbacks return correct answers
and not merely answers.
"""

import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import mongomock
from mongomock.gridfs import enable_gridfs_integration

import vulnerability_report as vr
from platform_common.evidence import EvidenceStore
from server import create_app

enable_gridfs_integration()


try:
    from vuln_fakes import FakeAPI, cve          # unittest discover -s tests
except ImportError:                               # python -m unittest tests.test_vulnerabilities
    from tests.vuln_fakes import FakeAPI, cve


class SearchTests(unittest.TestCase):
    def setUp(self):
        FakeAPI.catalogue, FakeAPI.reject_order, FakeAPI.reject_custom, FakeAPI.calls = [], False, False, []
        patcher = patch.object(vr, "API", FakeAPI)
        patcher.start()
        self.addCleanup(patcher.stop)

    def search(self, **kw):
        args = dict(start="2026-10-13", end="2026-10-14")
        args.update(kw)
        return vr.search_vulnerabilities(**args)

    def test_published_basis_ignores_the_bulk_import_day(self):
        # Both rows were imported on 13 Oct in one bulk run; only one was
        # published in the selected range. This is the bug the user saw: the
        # range selected the import day, not the CVEs of those days.
        FakeAPI.catalogue = [cve("CVE-2023-41084", "2023-09-01", "2026-10-13", 10, "CRITICAL"),
                             cve("CVE-2026-11111", "2026-10-13", "2026-10-13", 7.5, "HIGH")]
        names = [r["name"] for r in self.search()["rows"]]
        self.assertEqual(names, ["CVE-2026-11111"])

    def test_imported_basis_keeps_the_old_meaning(self):
        FakeAPI.catalogue = [cve("CVE-2023-41084", "2023-09-01", "2026-10-13", 10, "CRITICAL"),
                             cve("CVE-2026-11111", "2026-10-13", "2026-10-13", 7.5, "HIGH")]
        self.assertEqual({r["name"] for r in self.search(basis="imported")["rows"]},
                         {"CVE-2023-41084", "CVE-2026-11111"})

    def test_modified_basis(self):
        FakeAPI.catalogue = [cve("CVE-2023-41084", "2023-09-01", "2026-10-01", 10, "CRITICAL", modified="2026-10-14"),
                             cve("CVE-2026-11111", "2026-10-13", "2026-10-13", 7.5, "HIGH")]
        self.assertEqual([r["name"] for r in self.search(basis="modified")["rows"]],
                         ["CVE-2023-41084", "CVE-2026-11111"])

    def test_explicit_cve_ignores_dates_and_reports_missing(self):
        FakeAPI.catalogue = [cve("CVE-2023-41084", "2023-09-01", "2026-10-13", 10, "CRITICAL")]
        result = self.search(start="2026-01-01", end="2026-01-02",
                             cves="cve-2023-41084, CVE-2023-34362")
        self.assertEqual([r["name"] for r in result["rows"]], ["CVE-2023-41084"])
        self.assertEqual(result["missing"], ["CVE-2023-34362"])

    def test_cve_excluded_by_severity_is_not_reported_missing(self):
        FakeAPI.catalogue = [cve("CVE-2023-41084", "2023-09-01", "2026-10-13", 5, "MEDIUM")]
        result = self.search(cves="CVE-2023-41084", severity="critical")
        self.assertEqual(result["rows"], [])
        self.assertEqual(result["missing"], [])

    def test_severity_and_kev_filters(self):
        FakeAPI.catalogue = [cve("CVE-2026-00001", "2026-10-13", "2026-10-13", 9.8, "CRITICAL", True),
                             cve("CVE-2026-00002", "2026-10-13", "2026-10-13", 9.1, "CRITICAL", False),
                             cve("CVE-2026-00003", "2026-10-13", "2026-10-13", 5.0, "MEDIUM", True),
                             cve("CVE-2026-00004", "2026-10-13", "2026-10-13", None, None, None)]
        self.assertEqual([r["name"] for r in self.search(severity="critical")["rows"]],
                         ["CVE-2026-00001", "CVE-2026-00002"])
        self.assertEqual([r["name"] for r in self.search(kev=True)["rows"]],
                         ["CVE-2026-00001", "CVE-2026-00003"])
        self.assertEqual([r["name"] for r in self.search(severity="CRITICAL", kev=True)["rows"]],
                         ["CVE-2026-00001"])

    def test_filters_stay_correct_when_server_rejects_custom_filters(self):
        FakeAPI.reject_custom = True
        FakeAPI.catalogue = [cve("CVE-2026-00001", "2026-10-13", "2026-10-13", 9.8, "CRITICAL", True),
                             cve("CVE-2026-00002", "2026-10-13", "2026-10-13", 5.0, "MEDIUM", False)]
        result = self.search(severity="critical", kev=True)
        self.assertEqual([r["name"] for r in result["rows"]], ["CVE-2026-00001"])
        self.assertFalse(result["ordered_by_server"])

    def test_cap_keeps_the_most_severe_not_an_arbitrary_slice(self):
        # 120 rows, the 3 worst deliberately at the end of the natural order.
        FakeAPI.catalogue = [cve("CVE-2026-%05d" % i, "2026-10-13", "2026-10-13", 1.0 + (i % 5) * 0.1, "LOW")
                             for i in range(1, 118)]
        FakeAPI.catalogue += [cve("CVE-2026-90001", "2026-10-13", "2026-10-13", 10, "CRITICAL"),
                              cve("CVE-2026-90002", "2026-10-13", "2026-10-13", 9.9, "CRITICAL"),
                              cve("CVE-2026-90003", "2026-10-13", "2026-10-13", 9.8, "CRITICAL")]
        result = self.search(limit=5)
        self.assertTrue(result["capped"])
        self.assertTrue(result["ordered_by_server"])
        self.assertEqual([r["name"] for r in result["rows"][:3]],
                         ["CVE-2026-90001", "CVE-2026-90002", "CVE-2026-90003"])

    def test_cap_without_server_ordering_is_flagged_as_a_sample(self):
        FakeAPI.reject_order = True
        FakeAPI.catalogue = [cve("CVE-2026-%05d" % i, "2026-10-13", "2026-10-13", 5, "MEDIUM") for i in range(1, 30)]
        result = self.search(limit=5)
        self.assertTrue(result["capped"])
        self.assertFalse(result["ordered_by_server"])
        self.assertEqual(len(result["rows"]), 5)

    def test_exactly_limit_rows_is_not_capped(self):
        FakeAPI.catalogue = [cve("CVE-2026-%05d" % i, "2026-10-13", "2026-10-13", 5, "MEDIUM") for i in range(1, 6)]
        result = self.search(limit=5)
        self.assertFalse(result["capped"])
        self.assertEqual(len(result["rows"]), 5)

    def test_pagination_reaches_every_page(self):
        FakeAPI.catalogue = [cve("CVE-2026-%05d" % i, "2026-10-13", "2026-10-13", 5, "MEDIUM") for i in range(1, 131)]
        self.assertEqual(len(self.search(limit=500)["rows"]), 130)

    def test_scan_limit_is_reported_not_hidden(self):
        # The server cannot filter, so the severity filter is applied here by
        # scanning; a range larger than the scan bound must say it is partial.
        FakeAPI.reject_custom = True
        FakeAPI.catalogue = [cve("CVE-2026-%05d" % i, "2026-10-13", "2026-10-13", 5, "MEDIUM") for i in range(1, 80)]
        with patch.object(vr, "MAX_SCAN", 60):
            result = self.search(severity="critical")
        self.assertTrue(result["scan_limited"])

    def test_invalid_input_is_rejected(self):
        for kw in (dict(basis="nonsense"), dict(severity="URGENT"), dict(start="2026-10-15", end="2026-10-14"),
                   dict(cves="CVE-12"), dict(start="x")):
            with self.assertRaises(ValueError, msg=str(kw)):
                self.search(**kw)

    def test_list_wrapper_returns_rows(self):
        FakeAPI.catalogue = [cve("CVE-2026-11111", "2026-10-13", "2026-10-13", 7.5, "HIGH")]
        self.assertEqual(len(vr.list_vulnerabilities("2026-10-13", "2026-10-14")), 1)


class RouteTests(unittest.TestCase):
    def setUp(self):
        FakeAPI.catalogue = [cve("CVE-2026-11111", "2026-10-13", "2026-10-13", 7.5, "HIGH", True)]
        FakeAPI.reject_order = FakeAPI.reject_custom = False
        FakeAPI.calls = []
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        db = mongomock.MongoClient().test
        evidence = EvidenceStore(db, Path(self.tmp.name) / "key", create=True)
        self.client = create_app(db, evidence, {"TESTING": True}).test_client()
        env = patch.dict(os.environ, REPORT_ADMIN_EMAIL="admin@example.test", REPORT_ADMIN_PASSWORD="test-only-value")
        env.start()
        self.addCleanup(env.stop)
        patcher = patch.object(vr, "API", FakeAPI)
        patcher.start()
        self.addCleanup(patcher.stop)
        csrf = self.client.get("/api/session").json["csrf"]
        login = self.client.post("/api/login", json={"email": "admin@example.test", "password": "test-only-value"},
                                 headers={"X-CSRF-Token": csrf})
        self.assertEqual(login.status_code, 200)

    def test_requires_login(self):
        anonymous = create_app(mongomock.MongoClient().t2, EvidenceStore(mongomock.MongoClient().t2, Path(self.tmp.name) / "k2", create=True),
                               {"TESTING": True}).test_client()
        self.assertEqual(anonymous.get("/api/vulnerabilities?start=2026-10-13&end=2026-10-14").status_code, 401)

    def test_json_carries_completeness_flags(self):
        r = self.client.get("/api/vulnerabilities?start=2026-10-13&end=2026-10-14&cves=CVE-2026-11111,CVE-2020-0001")
        self.assertEqual(r.status_code, 200)
        self.assertEqual(r.json["count"], 1)
        self.assertEqual(r.json["missing"], ["CVE-2020-0001"])
        for key in ("capped", "scan_limited", "basis", "ordered_by_server"):
            self.assertIn(key, r.json)

    def test_filters_reach_the_search(self):
        r = self.client.get("/api/vulnerabilities?start=2026-10-13&end=2026-10-14&basis=published&severity=critical&kev=1")
        self.assertEqual(r.status_code, 200)
        self.assertEqual(r.json["count"], 0)
        self.assertEqual(r.json["basis"], "published")
        r = self.client.get("/api/vulnerabilities?start=2026-10-13&end=2026-10-14&severity=high&kev=1")
        self.assertEqual(r.json["count"], 1)

    def test_bad_filter_is_a_clear_400_not_a_stale_screen(self):
        r = self.client.get("/api/vulnerabilities?start=2026-10-15&end=2026-10-14")
        self.assertEqual(r.status_code, 400)
        self.assertIn("error", r.json)
        self.assertEqual(self.client.get("/api/vulnerabilities?start=2026-10-13&end=2026-10-14&basis=zzz").status_code, 400)

    def test_opencti_failure_is_an_error_not_an_empty_result(self):
        with patch.object(FakeAPI, "query", side_effect=RuntimeError("OpenCTI query rejected")):
            r = self.client.get("/api/vulnerabilities?start=2026-10-13&end=2026-10-14")
        self.assertEqual(r.status_code, 503)

    def test_pdf_downloads_and_is_a_pdf(self):
        r = self.client.get("/api/vulnerabilities/report.pdf?start=2026-10-13&end=2026-10-14&cves=CVE-2026-11111,CVE-2020-0001")
        self.assertEqual(r.status_code, 200)
        self.assertEqual(r.mimetype, "application/pdf")
        self.assertTrue(r.data.startswith(b"%PDF"))
        self.assertIn("attachment", r.headers["Content-Disposition"])

    def test_pdf_with_no_matches_still_renders(self):
        r = self.client.get("/api/vulnerabilities/report.pdf?start=2026-10-13&end=2026-10-14&severity=low")
        self.assertEqual(r.status_code, 200)
        self.assertTrue(r.data.startswith(b"%PDF"))


class PdfTextTests(unittest.TestCase):
    def test_pdf_states_missing_ids_and_cap(self):
        try:
            import fitz
        except ImportError:  # pragma: no cover
            self.skipTest("PyMuPDF not installed")
        meta = {"basis": "published", "missing": ["CVE-2023-34362"], "capped": True,
                "ordered_by_server": False, "scan_limited": True, "severity": "CRITICAL", "kev": True}
        body = vr.make_vulnerability_pdf("2026-10-13", "2026-10-14", [], meta=meta)
        text = "".join(page.get_text() for page in fitz.open(stream=body, filetype="pdf"))
        for needle in ("CVE-2023-34362", "CRITICAL", "500"):
            self.assertIn(needle, text)


if __name__ == "__main__":
    unittest.main()
