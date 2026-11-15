"""A censored body has text in it. That one fact caused every defect below.

WHAT WENT WRONG
---------------
LeakRadar answers a LOCKED part with `censored: true` and a masked body. The
body is not empty - it contains characters. So this test:

    if probe.get("text") or probe.get("content"):   # "it has text, so it is unlocked"

is TRUE for a part nobody has paid for. Three places made that inference:

  1. approval_watcher._handle_raw()  "try free first" - declared locked parts
     already unlocked, recorded them done, stored the MASKED text as evidence,
     swapped the label to DONE, and spent nothing. A silent no-op that reported
     success. This is why an approved report produced no new evidence.

  2. approve.py cost_of() - printed "FREE - the provider already has this entry
     unlocked" against all 25 reports. Approving on that reading would have
     spent a point each while the tool said they were free.

  3. _entry_key() keyed the ledger per ENTRY, on the conclusion drawn from
     those same censored reads ("blocks 4, 10 and 16 came back with 0 points
     spent"). They came back censored. A point buys ONE part; the paid record
     carries `first_unlocked_seq`, singular.

The fix is one predicate, part_is_readable(), used everywhere, and it reads the
provider's own verdict instead of inferring one from the presence of
characters.
"""

from __future__ import annotations

import os
import sys
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from leakradar.approval_watcher import ApprovalWatcher  # noqa: E402

readable = ApprovalWatcher.part_is_readable
key = ApprovalWatcher._entry_key

CENSORED_BODY = "SOFT: Chrome\nURL: https://syriantec.com\nUSER: a****@***\nPASS: ********"


class CensoredIsNotUnlocked(unittest.TestCase):
    def test_a_censored_part_with_text_is_not_readable(self):
        # The exact shape that fooled all three call sites.
        self.assertFalse(readable({"censored": True, "text": CENSORED_BODY}))

    def test_a_censored_part_with_content_is_not_readable(self):
        self.assertFalse(readable({"censored": True, "content": CENSORED_BODY}))

    def test_an_uncensored_part_with_text_is_readable(self):
        self.assertTrue(readable({"censored": False, "text": "USER: a@b\nPASS: real"}))

    def test_a_part_with_no_censored_field_is_judged_on_content(self):
        self.assertTrue(readable({"text": "something"}))
        self.assertFalse(readable({"text": ""}))

    def test_the_old_test_and_the_new_one_disagree_on_the_case_that_mattered(self):
        probe = {"censored": True, "text": CENSORED_BODY}
        old_verdict = bool(probe.get("text") or probe.get("content"))
        self.assertTrue(old_verdict, "the old test said unlocked")
        self.assertFalse(readable(probe), "the new test says locked")


class NothingMakesTheJudgementRaise(unittest.TestCase):
    def test_none_is_not_readable(self):
        self.assertFalse(readable(None))

    def test_an_empty_dict_is_not_readable(self):
        self.assertFalse(readable({}))

    def test_a_truthy_censored_value_counts_as_censored(self):
        for value in (True, 1, "true", "yes"):
            with self.subTest(censored=value):
                self.assertFalse(readable({"censored": value, "text": "x"}))

    def test_a_falsy_censored_value_does_not_block_a_real_body(self):
        for value in (False, 0, None, ""):
            with self.subTest(censored=value):
                self.assertTrue(readable({"censored": value, "text": "x"}))


class TheLedgerKeysPerPart(unittest.TestCase):
    def test_two_parts_of_one_entry_get_different_keys(self):
        self.assertNotEqual(key(123, "dump.txt", 4), key(123, "dump.txt", 10),
                            "an entry-level key makes part 10 look paid after "
                            "buying part 4, so it is skipped and never fetched")

    def test_the_same_part_gets_the_same_key(self):
        self.assertEqual(key(123, "dump.txt", 4), key(123, "dump.txt", 4))

    def test_the_key_contains_all_three_identifiers(self):
        k = key(123, "dump.txt", 4)
        self.assertIn("123", k)
        self.assertIn("dump.txt", k)
        self.assertTrue(k.endswith(":4"))

    def test_the_old_entry_level_key_is_still_reachable(self):
        # Two records already exist in the live ledger under the old shape.
        # Changing the key must not orphan them into a silent re-purchase.
        self.assertEqual(key(123, "dump.txt"), "raw:123:dump.txt")

    def test_different_entries_never_collide(self):
        self.assertNotEqual(key(1, "a.txt", 1), key(1, "b.txt", 1))
        self.assertNotEqual(key(1, "a.txt", 1), key(2, "a.txt", 1))


class WhatThisWouldHaveCost(unittest.TestCase):
    """The scenario in one test, so the regression has a price attached."""

    def test_twenty_five_reports_all_read_as_free_under_the_old_rule(self):
        probes = [{"censored": True, "text": CENSORED_BODY} for _ in range(25)]
        old_free = sum(1 for p in probes if p.get("text") or p.get("content"))
        new_free = sum(1 for p in probes if readable(p))
        self.assertEqual(old_free, 25, "every report printed FREE")
        self.assertEqual(new_free, 0, "not one of them is actually free")


if __name__ == "__main__":
    unittest.main(verbosity=2)
