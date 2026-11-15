"""Which locked record to buy next, and why that one.

458 findings, 346 of them locked, 5 readable. The only tool for closing that
gap labelled ONE report chosen by a search string, so a human picked the next
purchase out of 346 near-identical rows with nothing to go on.

These tests are about the ORDER. A planner that returns the right set in the
wrong order spends the first day's points on the least useful twenty.
"""

from __future__ import annotations

import os
import sys
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
sys.path.insert(0, os.path.join(ROOT, "tools"))

from unlock_plan import candidates, rank  # noqa: E402


def row(asset="syriantec.com", info="raw_file_block", applicability="confirmed",
        has_password=False, container=1, entry="a.txt", seq=1, observed="2026-09-01"):
    return {"event_id": f"{container}-{entry}-{seq}", "title": "t", "assets": [asset],
            "asset": asset, "container_id": container, "entry_path": entry, "seq": seq,
            "observed_at": observed, "info_type": info, "applicability": applicability,
            "has_password": has_password, "paid_state": ""}


class FakeLedger:
    def __init__(self, paid=()):
        self.paid = set(paid)

    def get(self, key):
        return {"state": "done"} if key in self.paid else None


class FakeEvents:
    def __init__(self, docs):
        self.docs = docs

    def find(self, query):
        return iter(self.docs)


def event(container=1, entry="a.txt", seq=1, asset="syriantec.com",
          info="raw_file_block", applicability="confirmed", has_password=False):
    return {"id": f"ev-{container}-{seq}", "title": "x", "observed_at": "2026-09-01",
            "meta": {"container_id": container, "entry_path": entry, "seq": seq,
                     "monitored_value": asset, "has_password": has_password,
                     "classification": {"matched_values": [asset]}},
            "assessment": {"information_type": info, "asset_applicability": applicability}}


def credential_event(username="admin@syriantec.com", url="https://syriantec.com/mail",
                     asset="syriantec.com", run_id="204997", leak_id="LR-1"):
    """A credential record: a notification run and a search term, no container."""
    observables = []
    if username:
        observables.append({"type": "email", "value": username})
    if url:
        observables.append({"type": "url", "value": url})
    return {"id": "ev-cred", "title": "credential exposed", "observed_at": "2026-09-22",
            "observables": observables,
            "meta": {"notification_run_id": run_id, "leakradar_id": leak_id,
                     "monitored_value": asset, "has_password": True,
                     "classification": {"matched_values": [asset]}},
            "assessment": {"information_type": "credential_pair",
                           "asset_applicability": "confirmed"}}


class ConfirmedBeatsProbable(unittest.TestCase):
    def test_a_confirmed_asset_is_bought_before_a_probable_one(self):
        ordered = rank([row(applicability="probable", seq=1, entry="p.txt"),
                        row(applicability="confirmed", seq=2, entry="c.txt")])
        self.assertEqual(ordered[0]["applicability"], "confirmed")

    def test_a_bare_mention_sinks_below_both(self):
        ordered = rank([row(applicability="mentioned", entry="m.txt"),
                        row(applicability="probable", entry="p.txt"),
                        row(applicability="confirmed", entry="c.txt")])
        self.assertEqual([r["applicability"] for r in ordered],
                         ["confirmed", "probable", "mentioned"])


class ACredentialBeatsARawBlock(unittest.TestCase):
    def test_a_credential_pair_comes_first(self):
        ordered = rank([row(info="raw_file_block", entry="r.txt"),
                        row(info="credential_pair", entry="c.txt")])
        self.assertEqual(ordered[0]["info_type"], "credential_pair")

    def test_a_password_behind_the_lock_breaks_the_tie(self):
        ordered = rank([row(info="credential_pair", has_password=False, entry="a.txt"),
                        row(info="credential_pair", has_password=True, entry="b.txt")])
        self.assertTrue(ordered[0]["has_password"])


class BreadthBeforeDepth(unittest.TestCase):
    """Twenty blocks of one file cost twenty points and describe one
    compromise. Twenty different files are twenty different answers."""

    def test_one_part_per_entry_comes_before_any_second_part(self):
        rows = ([row(entry="big.txt", seq=i) for i in range(5)]
                + [row(entry="other.txt", seq=1)])
        ordered = rank(rows)
        entries = [r["entry_path"] for r in ordered]
        self.assertEqual(entries[:2], ["big.txt", "other.txt"],
                         "the second file waited behind four blocks of the first")

    def test_the_remaining_parts_are_still_offered_afterwards(self):
        rows = [row(entry="big.txt", seq=i) for i in range(4)]
        self.assertEqual(len(rank(rows)), 4, "later parts were dropped, not deferred")

    def test_each_row_says_how_many_siblings_it_has(self):
        rows = [row(entry="big.txt", seq=i) for i in range(3)]
        self.assertEqual(rank(rows)[0]["siblings"], 2)


class EveryRowExplainsItself(unittest.TestCase):
    def test_the_reason_names_the_facts_that_ranked_it(self):
        found = rank([row(applicability="confirmed", info="credential_pair",
                          has_password=True)])[0]
        self.assertIn("confirmed", found["why"])
        self.assertIn("credential_pair", found["why"])
        self.assertIn("كلمة مرور", found["why"])

    def test_siblings_are_mentioned_when_they_exist(self):
        rows = [row(entry="big.txt", seq=i) for i in range(3)]
        self.assertIn("جزءاً آخر", rank(rows)[0]["why"])


class NothingAlreadyPaidForIsOffered(unittest.TestCase):
    def test_a_part_in_the_ledger_is_excluded(self):
        from leakradar.approval_watcher import ApprovalWatcher
        key = ApprovalWatcher._entry_key(1, "a.txt", 1)
        found, _ = candidates(FakeEvents([event(seq=1), event(seq=2)]), FakeLedger({key}))
        self.assertEqual([r["seq"] for r in found], [2])

    def test_an_event_with_no_raw_target_is_skipped(self):
        broken = {"id": "x", "meta": {"container_id": 1}, "assessment": {}}
        self.assertEqual(candidates(FakeEvents([broken]), FakeLedger())[0], [])

    def test_the_asset_filter_narrows_without_dropping_the_rest_of_the_record(self):
        docs = [event(asset="syriantec.com", seq=1),
                event(asset="185.89.98.12", seq=2)]
        found, _ = candidates(FakeEvents(docs), FakeLedger(), asset_filter="syriantec")
        self.assertEqual(len(found), 1)
        self.assertEqual(found[0]["asset"], "syriantec.com")


class BothUnlockPathsAreVisible(unittest.TestCase):
    """The bug the first live run exposed.

    candidates() queried `meta.container_id exists`, which is the raw-file
    path. Credential records reach LeakRadar through a notification run and
    carry no container_id, so the planner could not see one - while its own
    ranking put credentials first. The top 25 came back as 25 raw blocks and
    the credential rule was unreachable, exactly like the KEV rule that
    demanded `confirmed` from a path that only ever produced `probable`.
    """

    def plan(self, docs):
        return rank(candidates(FakeEvents(docs), FakeLedger())[0])

    def test_a_credential_record_is_a_candidate(self):
        found = self.plan([credential_event()])
        self.assertEqual(len(found), 1)
        self.assertEqual(found[0]["path"], "credential")

    def test_a_credential_outranks_a_raw_block(self):
        found = self.plan([event(seq=1), credential_event()])
        self.assertEqual(found[0]["info_type"], "credential_pair",
                         "25 raw blocks came back ahead of every account")

    def test_both_paths_appear_together(self):
        found = self.plan([event(seq=1), event(seq=2), credential_event()])
        self.assertEqual({r["path"] for r in found}, {"raw", "credential"})

    def test_a_record_aim_outranks_an_asset_aim(self):
        broad = credential_event(username="", url="https://syriantec.com")
        exact = credential_event(username="admin@syriantec.com")
        found = self.plan([broad, exact])
        self.assertEqual(found[0]["aim"], "record")

    def test_a_record_with_only_the_asset_to_aim_at_is_still_offered(self):
        # My first version of this test expected it to be refused. It is not,
        # and should not be: with no account name the watcher falls back to
        # the monitored value and buys ONE of the records matching it. That
        # is a weaker purchase, not an impossible one - so it is offered, and
        # ranked below an exactly-aimed record.
        broad = credential_event(username="", url="")
        found = self.plan([broad])
        self.assertEqual(len(found), 1)
        self.assertEqual(found[0]["aim"], "asset")
        self.assertIn("واحداً من عدة", found[0]["why"])

    def test_a_record_with_nothing_to_aim_at_is_not_offered(self):
        # No account, no url, no monitored value, no observable to fall back
        # on. The watcher refuses these rather than buy an arbitrary record
        # from the run, so offering one would waste a slot in the plan.
        blind = credential_event(username="", url="")
        blind["meta"].pop("monitored_value")
        blind["meta"]["classification"] = {"matched_values": []}
        self.assertEqual(self.plan([blind]), [])

    def test_a_record_with_no_run_id_is_not_offered(self):
        orphan = credential_event()
        orphan["meta"].pop("notification_run_id")
        self.assertEqual(self.plan([orphan]), [])

    def test_an_already_bought_credential_is_excluded(self):
        paid = credential_event()
        found = rank(candidates(FakeEvents([paid]),
                                FakeLedger({str(paid["meta"]["leakradar_id"])}))[0])
        self.assertEqual(found, [])

    def test_the_reason_says_how_precisely_a_point_aims(self):
        found = self.plan([credential_event()])[0]
        self.assertIn("بالتحديد", found["why"])


class TheRawPathAimsExactly(unittest.TestCase):
    """A correction to this file's own first version.

    Raw rows were labelled "asset" - one of several matching the term. They
    are not: `raw_part()` addresses a part by (container_id, entry_path, seq),
    the narrowest purchase the provider offers. Every raw row in the first
    live run told the reader the opposite of the truth, which would steer a
    person away from the precise buy and toward the vague one.
    """

    def test_a_raw_part_is_an_exact_purchase(self):
        found, _ = candidates(FakeEvents([event(seq=7)]), FakeLedger())
        self.assertEqual(found[0]["aim"], "record")

    def test_its_reason_says_so(self):
        found = rank(candidates(FakeEvents([event(seq=7)]), FakeLedger())[0])
        self.assertIn("بالتحديد", found[0]["why"])
        self.assertNotIn("واحداً من عدة", found[0]["why"])


class NothingIsDroppedInSilence(unittest.TestCase):
    """48 of 49 accounts vanished from the first live plan without a word.

    The tool printed a tidy 25 and a total, so the output looked complete. It
    is the same failure as a report that hides its filters, committed by the
    tool that was built after complaining about exactly that.
    """

    def test_a_credential_with_no_run_is_counted_not_just_skipped(self):
        orphan = credential_event()
        orphan["meta"].pop("notification_run_id")
        rows, excluded = candidates(FakeEvents([orphan]), FakeLedger())
        self.assertEqual(rows, [])
        self.assertEqual(excluded["no_run_id"], 1)

    def test_an_unaimable_credential_is_counted_under_its_own_reason(self):
        blind = credential_event(username="", url="")
        blind["meta"].pop("monitored_value")
        blind["meta"]["classification"] = {"matched_values": []}
        _rows, excluded = candidates(FakeEvents([blind]), FakeLedger())
        self.assertEqual(excluded["cannot_aim"] + excluded["no_run_id"], 1)

    def test_an_already_paid_record_is_counted(self):
        from leakradar.approval_watcher import ApprovalWatcher
        key = ApprovalWatcher._entry_key(1, "a.txt", 1)
        _rows, excluded = candidates(FakeEvents([event(seq=1)]), FakeLedger({key}))
        self.assertEqual(excluded["already_paid"], 1)

    def test_an_asset_filter_says_how_many_it_hid(self):
        docs = [event(asset="syriantec.com", seq=1), event(asset="185.89.98.12", seq=2)]
        _rows, excluded = candidates(FakeEvents(docs), FakeLedger(), asset_filter="syriantec")
        self.assertEqual(excluded["other_asset"], 1)

    def test_every_rejected_record_lands_in_exactly_one_bucket(self):
        docs = [event(seq=1), credential_event(),
                {"id": "junk", "meta": {}, "assessment": {}}]
        rows, excluded = candidates(FakeEvents(docs), FakeLedger())
        self.assertEqual(len(rows) + sum(excluded.values()), len(docs),
                         "a record was neither planned nor accounted for")


class ThePlannerCannotSpend(unittest.TestCase):
    """The safety property, asserted on the source itself.

    Every guard that makes spending safe - the per-part ledger, the free probe
    that reads `censored`, the daily ceiling, the paid-but-censored state -
    lives in the approval watcher. A second spending path would be a second
    place to get all of that wrong, and the first took six overlapping bugs to
    get right. So this tool labels and stops.
    """

    def source(self):
        """The planner's CODE, with comments and docstrings removed.

        Scanning the raw text flagged the word `raw_part()` inside a comment
        explaining why the raw path aims exactly - prose about an endpoint
        reported as a call to it. The same mistake had already been made an
        hour earlier in the compose guard, where a comment reading
        `# NOT ${VAR:?}` was flagged as a use of that form.

        A guard that reports the warning sign as the hazard gets switched off,
        so this reads tokens rather than characters.
        """
        import io as _io
        import tokenize
        path = os.path.join(ROOT, "tools", "unlock_plan.py")
        with open(path, encoding="utf-8") as handle:
            text = handle.read()
        kept = []
        previous = tokenize.INDENT
        for token in tokenize.generate_tokens(_io.StringIO(text).readline):
            if token.type == tokenize.COMMENT:
                continue
            # A string on its own line after a NEWLINE/INDENT is a docstring.
            if token.type == tokenize.STRING and previous in (
                    tokenize.NEWLINE, tokenize.INDENT, tokenize.DEDENT,
                    tokenize.NL, tokenize.ENCODING):
                previous = token.type
                continue
            if token.type not in (tokenize.NL, tokenize.NEWLINE,
                                  tokenize.INDENT, tokenize.DEDENT):
                previous = token.type
            kept.append(token.string)
        return " ".join(kept)

    def test_the_scan_reads_code_and_not_comments(self):
        # Guards the guard: if the stripper returned nothing, every assertion
        # below would pass by finding nothing to object to.
        code = self.source()
        self.assertIn("def candidates", code)
        self.assertIn("ApprovalWatcher", code)
        self.assertNotIn("WHY THIS EXISTS", code, "a docstring reached the scan")
        self.assertNotIn("the narrowest purchase", code, "a comment reached the scan")

    def test_it_never_calls_the_billing_endpoint(self):
        self.assertNotIn("raw_part", self.source(),
                         "the planner reaches for the endpoint that can bill")

    def test_it_never_sets_approved_true(self):
        text = self.source()
        for forbidden in ("approved=True", "auto_unlock", "unlock_once"):
            with self.subTest(token=forbidden):
                self.assertNotIn(forbidden, text)

    def test_it_does_not_import_the_leakradar_client(self):
        self.assertNotIn("LeakRadarClient", self.source())


if __name__ == "__main__":
    unittest.main(verbosity=2)
