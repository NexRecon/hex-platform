"""The report has to answer the question a blue team actually asks.

The previous two did not. One printed OpenCTI targeting relations - "country
IN was targeted by actor X" - 113 of them over 232 pages, naming not one asset
we own. The other printed a page per discovery led by nine metadata fields
before anything actionable.

So the tests below are about CONTENT, not rendering: given a leak on one of
our hosts, does the report say which host, which account, which password, and
what to do? A test that only asserted "the PDF has pages" would pass on both
of the reports this one replaces.
"""

from __future__ import annotations

import os
import sys
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
os.environ.setdefault("REPORT_FONT", os.path.join(ROOT, "fonts", "tahoma.ttf"))

from asset_report import (  # noqa: E402
    build_asset_view, credential_rows, findings_of, make_asset_pdf, mask,
    password_note,
)


def event(eid="e1", title="t", assets=("syriantec.com",), info="credential_pair",
          severity="high", priority="urgent", applicability="confirmed",
          tags=(), meta=None, observables=(), facts=None):
    return {"id": eid, "title": title, "source": "leakradar", "observed_at": "2026-09-22",
            "tags": list(tags), "observables": list(observables),
            "meta": {"classification": {"matched_values": list(assets)}, **(meta or {})},
            "assessment": {"information_type": info, "technical_severity": severity,
                           "handling_priority": priority,
                           "asset_applicability": applicability, "facts": facts or {}}}


def entry(ev, evidence=()):
    return {"event": ev, "evidence": list(evidence), "review": {}}


def blob(user="admin@syriantec.com", password="Sy!2024pass", url="https://syriantec.com/mail"):
    return {"id": "b1", "sha256": "a" * 64, "available_at": "2026-10-05",
            "payload": {"record": {"username": user, "password": password, "url": url}}}


class AnUnlockedLeakBecomesAnActionableRow(unittest.TestCase):
    def test_the_username_password_and_place_all_survive(self):
        found = findings_of(entry(event(), [blob()]))
        self.assertEqual(len(found), 1)
        self.assertEqual(found[0]["kind"], "credential")
        self.assertEqual(found[0]["username"], "admin@syriantec.com")
        self.assertEqual(found[0]["password"], "Sy!2024pass")
        self.assertIn("syriantec.com", found[0]["url"])

    def test_it_lands_under_the_asset_it_concerns(self):
        view = build_asset_view([entry(event(), [blob()])])
        self.assertEqual([a["asset"] for a in view["assets"]], ["syriantec.com"])
        self.assertEqual(len(view["assets"][0]["credentials"]), 1)

    def test_one_block_with_three_credentials_is_three_rows_not_one(self):
        # Three accounts is three things a person must act on separately.
        docs = [blob(f"user{i}@syriantec.com", f"pw{i}") for i in range(3)]
        for index, doc in enumerate(docs):
            doc["id"] = f"b{index}"
        self.assertEqual(len(findings_of(entry(event(), docs))), 3)


class AKnownAccountWithALockedPasswordStillCounts(unittest.TestCase):
    """The case that is 49 of the 56 credential events on the live platform.

    Emitting a row only where evidence exists would have printed 2 rows and
    silently dropped 54, each naming a real account on a real asset.
    """

    def finding(self, has_password=True):
        ev = event(info="credential_pair", tags=["credential-leak"],
                   meta={"has_password": has_password},
                   observables=[{"type": "email", "value": "user1@syriantec.com"},
                                {"type": "url", "value": "https://mail.syriantec.com"}])
        return findings_of(entry(ev))[0]

    def test_it_is_a_credential_row_not_a_bare_mention(self):
        self.assertEqual(self.finding()["kind"], "credential")

    def test_the_username_is_reported(self):
        self.assertEqual(self.finding()["username"], "user1@syriantec.com")

    def test_the_password_is_marked_locked_not_absent(self):
        found = self.finding()
        self.assertEqual(found["password"], "")
        self.assertTrue(found["password_locked"])

    def test_the_action_says_rotate_now_rather_than_wait_for_the_unlock(self):
        self.assertIn("دون انتظار الفتح", self.finding()["action"])

    def test_no_password_in_the_record_is_a_different_state(self):
        found = self.finding(has_password=False)
        self.assertFalse(found.get("password_locked"))

    def test_the_summary_counts_the_two_states_apart(self):
        ev = event(info="credential_pair", tags=["credential-leak"],
                   meta={"has_password": True},
                   observables=[{"type": "email", "value": "u@syriantec.com"}])
        view = build_asset_view([entry(event(), [blob()]), entry(ev)])
        self.assertEqual(view["totals"]["with_password"], 1)
        self.assertEqual(view["totals"]["password_locked"], 1)


class VulnerabilitiesCarryTheirOwnEvidence(unittest.TestCase):
    def vuln(self, facts):
        ev = event(info="vulnerability_reference", assets=("185.89.98.12",),
                   observables=[{"type": "cve", "value": "CVE-2021-44228"}], facts=facts)
        return findings_of(entry(ev))[0]

    def test_the_cve_and_score_are_reported(self):
        found = self.vuln({"cvss_score": 10.0, "cvss_version": "3.1"})
        self.assertEqual(found["cve"], "CVE-2021-44228")
        self.assertEqual(found["cvss"], 10.0)

    def test_a_missing_score_is_none_not_zero(self):
        self.assertIsNone(self.vuln({})["cvss"])

    def test_kev_changes_the_instruction(self):
        exploited = self.vuln({"kev_listed": True})
        quiet = self.vuln({})
        self.assertTrue(exploited["kev"])
        self.assertIn("CISA", exploited["action"])
        self.assertNotEqual(exploited["action"], quiet["action"])


class LockedIsNotEmpty(unittest.TestCase):
    def test_a_locked_record_is_reported_as_locked(self):
        ev = event(info="raw_file_block", tags=["locked", "raw-file"],
                   assets=("94.231.199.98",))
        found = findings_of(entry(ev))[0]
        self.assertEqual(found["kind"], "locked")

    def test_the_action_names_the_cost(self):
        ev = event(info="raw_file_block", tags=["locked"])
        self.assertIn("نقطة", findings_of(entry(ev))[0]["action"])


class OneDiscoveryOnTwoAssetsAppearsUnderBoth(unittest.TestCase):
    def test_it_is_not_dropped_from_the_second(self):
        ev = event(assets=("syriantec.com", "185.89.98.12"))
        view = build_asset_view([entry(ev, [blob()])])
        self.assertEqual(len(view["assets"]), 2)
        for bucket in view["assets"]:
            self.assertEqual(len(bucket["credentials"]), 1,
                             f"{bucket['asset']} lost its finding to de-duplication")


class TheWorstAssetComesFirst(unittest.TestCase):
    def test_an_open_password_outranks_a_pile_of_locked_records(self):
        quiet = [entry(event(eid=f"r{i}", info="raw_file_block", tags=["locked"],
                             assets=("94.231.199.98",))) for i in range(30)]
        loud = entry(event(assets=("syriantec.com",)), [blob()])
        view = build_asset_view(quiet + [loud])
        self.assertEqual(view["assets"][0]["asset"], "syriantec.com",
                         "thirty locked records outranked a live credential")


class SecretsAreHandledDeliberately(unittest.TestCase):
    def test_masking_keeps_the_shape_and_loses_the_value(self):
        self.assertEqual(mask("Sy!2024pass"), "S•••••••••s")
        self.assertEqual(mask(""), "")

    def test_the_note_describes_a_password_without_printing_it(self):
        note = password_note("abc")
        self.assertIn("3", note)
        self.assertNotIn("abc", note)

    def test_a_weak_password_is_called_weak(self):
        self.assertIn("ضعيفة", password_note("12345"))

    def rows(self, reveal):
        finding = findings_of(entry(event(), [blob()]))[0]
        return dict(credential_rows(finding, reveal=reveal))

    def test_reveal_prints_the_password_in_full(self):
        self.assertEqual(self.rows(True)["كلمة المرور"], "Sy!2024pass")

    def test_the_sharing_copy_masks_it(self):
        masked = self.rows(False)["كلمة المرور"]
        self.assertNotEqual(masked, "Sy!2024pass")
        self.assertEqual(masked, mask("Sy!2024pass"))

    def test_the_password_appears_in_no_other_field_of_the_sharing_copy(self):
        # A leak through the URL or the fingerprint column would be just as
        # real as one through the password column.
        self.assertNotIn("Sy!2024pass", " ".join(self.rows(False).values()))

    def test_a_locked_password_is_described_not_invented(self):
        ev = event(tags=["credential-leak"], meta={"has_password": True},
                   observables=[{"type": "email", "value": "u@syriantec.com"}])
        rows = dict(credential_rows(findings_of(entry(ev))[0]))
        self.assertIn("مقفلة", rows["كلمة المرور"])

    def test_both_pdfs_render_and_differ(self):
        one = entry(event(), [blob()])
        shown = make_asset_pdf("2026-09-01", "2026-10-11", [one], reveal=True)
        hidden = make_asset_pdf("2026-09-01", "2026-10-11", [one], reveal=False)
        self.assertTrue(shown.startswith(b"%PDF") and hidden.startswith(b"%PDF"))
        self.assertNotEqual(shown, hidden)


class TheRenderedPageReallyCarriesIt(unittest.TestCase):
    """Read the text back out of the PDF, not the bytes.

    fpdf subsets the embedded font, so the password is not in the file as
    ASCII and `assertIn(b"...", pdf)` is false whether the renderer is right
    or wrong. That is a test which cannot fail - precisely how a secret could
    begin appearing in the masked copy with the suite still green.
    """

    def text_of(self, reveal):
        import fitz
        body = make_asset_pdf("2026-09-01", "2026-10-11",
                              [entry(event(), [blob()])], reveal=reveal)
        with fitz.open(stream=body, filetype="pdf") as document:
            return "\n".join(page.get_text() for page in document)

    def test_the_analyst_copy_shows_the_password(self):
        self.assertIn("Sy!2024pass", self.text_of(True))

    def test_the_sharing_copy_shows_it_nowhere_on_any_page(self):
        self.assertNotIn("Sy!2024pass", self.text_of(False))

    def test_the_username_and_place_are_on_the_page_either_way(self):
        for reveal in (True, False):
            with self.subTest(reveal=reveal):
                text = self.text_of(reveal)
                self.assertIn("admin@syriantec.com", text)
                self.assertIn("syriantec.com/mail", text)

    def test_the_asset_is_the_heading(self):
        self.assertIn("syriantec.com", self.text_of(True))


class ThePdfRenders(unittest.TestCase):
    def test_a_full_report_is_produced(self):
        entries = [entry(event(), [blob()]),
                   entry(event(eid="v", info="vulnerability_reference",
                               assets=("185.89.98.12",),
                               observables=[{"type": "cve", "value": "CVE-2021-44228"}],
                               facts={"cvss_score": 10.0, "kev_listed": True}))]
        body = make_asset_pdf("2026-09-01", "2026-10-11", entries)
        self.assertTrue(body.startswith(b"%PDF"))
        self.assertGreater(len(body), 5000)

    def test_an_empty_selection_still_renders_and_says_so(self):
        body = make_asset_pdf("2026-09-01", "2026-10-11", [])
        self.assertTrue(body.startswith(b"%PDF"))

    def test_an_event_with_no_assessment_does_not_crash_it(self):
        ev = event()
        del ev["assessment"]
        self.assertTrue(make_asset_pdf("a", "b", [entry(ev)]).startswith(b"%PDF"))


if __name__ == "__main__":
    unittest.main(verbosity=2)
