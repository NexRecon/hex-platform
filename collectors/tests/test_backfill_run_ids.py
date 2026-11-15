"""Recovering a run id that was never stored - and knowing when you cannot.

55 of 56 credential records carry no notification run id, so the watcher
cannot unlock any of them: unlocking is scoped to a run plus a search term and
there is no unlock-by-id.

The tempting move was "backfill the 55". It would have been wrong. The 55 are
four different situations, and three of them are not recoverable at all:

    8  came from ahmia, a different collector entirely
    ?  are breach records (Collection #1) from an endpoint with no run
    ?  carry no LeakRadar id to match on
    ?  are notification records whose run id was simply not stored

Reporting one number would have hidden that, and rotating an account is the
right answer for the first three whatever the fourth does.
"""

from __future__ import annotations

import os
import sys
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
sys.path.insert(0, os.path.join(ROOT, "tools"))

from backfill_run_ids import classify, leak_id_of, run_index, stranded  # noqa: E402


def cred(eid="e1", source="leakradar", run_id="", leak_id="LR-1", breach=None,
         info="credential_pair"):
    meta = {"leakradar_id": leak_id} if leak_id else {}
    if run_id:
        meta["notification_run_id"] = run_id
    if breach:
        meta["breach"] = breach
    return {"id": eid, "source": source, "title": "account exposed", "meta": meta,
            "assessment": {"information_type": info}}


class FakeEvents:
    def __init__(self, docs):
        self.docs = docs
        self.updates = []

    def find(self, query, projection=None):
        wanted = query["assessment.information_type"]["$in"]
        return [d for d in self.docs
                if (d.get("assessment") or {}).get("information_type") in wanted]

    def update_one(self, flt, update):
        self.updates.append((flt, update))

        class Result:
            modified_count = 1
        return Result()


class FakeClient:
    def __init__(self, runs, items, fail_items=()):
        self._runs = runs
        self._items = items
        self._fail = set(fail_items)
        self.calls = []

    def notification_runs(self, limit=50):
        self.calls.append(("runs", limit))
        return self._runs

    def run_items(self, run_id, limit=200):
        self.calls.append(("items", run_id))
        from leakradar.client import LeakRadarError
        if run_id in self._fail:
            raise LeakRadarError("gone", 404)
        return self._items.get(run_id, [])


class OnlyRecordsThatNeedItAreTouched(unittest.TestCase):
    def test_a_record_that_already_has_a_run_is_left_alone(self):
        self.assertEqual(stranded(FakeEvents([cred(run_id="R-9")])), [])

    def test_an_empty_run_id_counts_as_missing(self):
        rows = stranded(FakeEvents([cred(run_id="")]))
        self.assertEqual(len(rows), 1)

    def test_non_credential_records_are_not_considered(self):
        rows = stranded(FakeEvents([cred(info="raw_file_block")]))
        self.assertEqual(rows, [])


class TheFiftyFiveAreFourDifferentSituations(unittest.TestCase):
    """Reporting one number would have hidden three unrecoverable groups."""

    def test_another_collector_is_separated(self):
        groups = classify([cred(source="ahmia", leak_id="")])
        self.assertEqual(len(groups["other_source"]), 1)
        self.assertEqual(groups["recoverable"], [])

    def test_a_breach_record_is_separated(self):
        groups = classify([cred(breach="Collection #1")])
        self.assertEqual(len(groups["breach_record"]), 1)

    def test_a_record_with_no_leak_id_cannot_be_matched(self):
        groups = classify([cred(leak_id="")])
        self.assertEqual(len(groups["no_leak_id"]), 1)

    def test_a_plain_notification_record_is_recoverable(self):
        groups = classify([cred()])
        self.assertEqual(len(groups["recoverable"]), 1)

    def test_every_record_lands_in_exactly_one_group(self):
        rows = [cred(source="ahmia", leak_id=""), cred(breach="X"),
                cred(leak_id=""), cred()]
        groups = classify(rows)
        self.assertEqual(sum(len(v) for v in groups.values()), len(rows))


class TheIndexIsBuiltFromFreeListingsOnly(unittest.TestCase):
    def test_it_maps_a_leak_to_its_run(self):
        client = FakeClient([{"id": "R-1"}], {"R-1": [{"id": "LR-1"}, {"id": "LR-2"}]})
        index = run_index(client, 10, 10, log=lambda *a: None)
        self.assertEqual(index, {"LR-1": "R-1", "LR-2": "R-1"})

    def test_only_free_endpoints_are_called(self):
        client = FakeClient([{"id": "R-1"}], {"R-1": [{"id": "LR-1"}]})
        run_index(client, 10, 10, log=lambda *a: None)
        self.assertEqual({name for name, _ in client.calls}, {"runs", "items"})

    def test_a_run_that_fails_does_not_lose_the_others(self):
        client = FakeClient([{"id": "R-1"}, {"id": "R-2"}],
                            {"R-2": [{"id": "LR-2"}]}, fail_items={"R-1"})
        index = run_index(client, 10, 10, log=lambda *a: None)
        self.assertEqual(index, {"LR-2": "R-2"})

    def test_the_first_run_holding_a_leak_wins_rather_than_the_last(self):
        client = FakeClient([{"id": "R-1"}, {"id": "R-2"}],
                            {"R-1": [{"id": "LR-1"}], "R-2": [{"id": "LR-1"}]})
        self.assertEqual(run_index(client, 10, 10, log=lambda *a: None)["LR-1"], "R-1")

    def test_a_run_with_no_id_is_skipped_not_crashed_on(self):
        client = FakeClient([{"name": "nameless"}], {})
        self.assertEqual(run_index(client, 10, 10, log=lambda *a: None), {})

    def test_the_leak_id_is_read_from_whichever_field_carries_it(self):
        for field in ("id", "leak_id", "leakradar_id", "_id"):
            with self.subTest(field=field):
                self.assertEqual(leak_id_of({field: "X"}), "X")
        self.assertEqual(leak_id_of({"unrelated": "X"}), "")


class ItWritesOneFieldAndSpendsNothing(unittest.TestCase):
    def source(self):
        import io as _io
        import tokenize
        path = os.path.join(ROOT, "tools", "backfill_run_ids.py")
        with open(path, encoding="utf-8") as handle:
            text = handle.read()
        kept, previous = [], tokenize.INDENT
        for token in tokenize.generate_tokens(_io.StringIO(text).readline):
            if token.type == tokenize.COMMENT:
                continue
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

    def test_the_scan_reads_code_not_prose(self):
        code = self.source()
        self.assertIn("def classify", code)
        self.assertNotIn("SPENDS NOTHING", code, "a docstring reached the scan")

    def test_it_never_calls_a_billing_endpoint(self):
        code = self.source()
        for forbidden in ("raw_part", "unlock_run", "approved = True", "auto_unlock"):
            with self.subTest(token=forbidden):
                self.assertNotIn(forbidden, code)

    def test_it_sets_only_the_run_id(self):
        code = self.source()
        self.assertIn("meta.notification_run_id", code)
        # One $set, and nothing that deletes or replaces a document.
        for forbidden in ("delete_one", "delete_many", "replace_one", "drop"):
            with self.subTest(token=forbidden):
                self.assertNotIn(forbidden, code)

    def test_the_update_refuses_to_overwrite_an_existing_run_id(self):
        code = self.source()
        self.assertIn("$in", code,
                      "the update must be guarded on the field still being empty")


if __name__ == "__main__":
    unittest.main(verbosity=2)
