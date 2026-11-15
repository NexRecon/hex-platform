"""The filter that matched nothing and said nothing.

MEASURED ON THE LIVE PLATFORM, against a report that demonstrably carried the
label (approve.py read it back, and stix_domain_object.read showed it):

    objectLabel = 'unlock-approved'                      -> 0 results
    objectLabel = 'adac22b4-24e6-4e00-9a3c-ee4b3fc0a98f' -> 1 result

label_filter() took label TEXT, on a belief written into its own docstring -
"`objectLabel` is resolved server-side" - that was never verified. Given text
where OpenCTI wants an id, the filter matches nothing and raises nothing.

The consequence was not a crash. The watcher started, logged "label query
verified", polled every 120 seconds, and ignored every approval ever made. No
error, no spend, no evidence. The only symptom available was an absence.

verify_can_see_labels() was written against exactly this: its docstring says a
bad filter key "would return an empty list forever, and the watcher would look
healthy while silently ignoring every approval". It caught only exceptions, so
an empty list sailed through it. The guard printed reassurance about the one
thing it could not detect.

So the signature now takes IDS, and resolution raises. A caller cannot
reproduce the mistake without going out of its way.
"""

from __future__ import annotations

import os
import sys
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from leakradar.approval_watcher import (  # noqa: E402
    APPROVED_LABEL,
    ApprovalWatcher,
    label_filter,
    label_filter_for,
    resolve_label_ids,
)

LABEL_ID = "adac22b4-24e6-4e00-9a3c-ee4b3fc0a98f"


class FakeOcti:
    """Answers label reads, and counts them so caching can be checked."""

    def __init__(self, known=None):
        self.known = known if known is not None else {APPROVED_LABEL: LABEL_ID}
        self.reads = 0
        self.label = self

    def read(self, filters=None):
        self.reads += 1
        wanted = filters["filters"][0]["values"][0]
        label_id = self.known.get(wanted)
        return {"id": label_id} if label_id else {}


class TheFilterCarriesIdsNotText(unittest.TestCase):
    def test_the_values_are_what_was_passed(self):
        built = label_filter(LABEL_ID)
        self.assertEqual(built["filters"][0]["values"], [LABEL_ID])

    def test_resolution_turns_a_name_into_an_id(self):
        self.assertEqual(resolve_label_ids(FakeOcti(), APPROVED_LABEL), [LABEL_ID])

    def test_label_filter_for_puts_the_id_in_the_filter(self):
        built = label_filter_for(FakeOcti(), APPROVED_LABEL)
        self.assertEqual(built["filters"][0]["values"], [LABEL_ID])
        self.assertNotIn(APPROVED_LABEL, str(built),
                         "the label TEXT must not reach the filter - that is the bug")

    def test_several_labels_are_anded_each_in_its_own_entry(self):
        octi = FakeOcti({"a": "id-a", "b": "id-b"})
        built = label_filter_for(octi, "a", "b")
        self.assertEqual(built["mode"], "and")
        self.assertEqual(len(built["filters"]), 2, "one entry each; a single entry "
                                                   "with two values is an OR")
        self.assertEqual([f["values"][0] for f in built["filters"]], ["id-a", "id-b"])


class AnUnresolvableLabelRaises(unittest.TestCase):
    """Because the alternative is a filter that quietly matches nothing."""

    def test_a_missing_label_raises_rather_than_filtering_on_nothing(self):
        with self.assertRaises(RuntimeError) as caught:
            resolve_label_ids(FakeOcti({}), "does-not-exist")
        self.assertIn("does-not-exist", str(caught.exception))

    def test_the_message_says_why_silence_would_be_worse(self):
        try:
            resolve_label_ids(FakeOcti({}), "nope")
        except RuntimeError as exc:
            self.assertIn("match nothing", str(exc))

    def test_one_missing_label_among_several_still_raises(self):
        with self.assertRaises(RuntimeError):
            resolve_label_ids(FakeOcti({"a": "id-a"}), "a", "missing")


class ResolutionIsCached(unittest.TestCase):
    """poll_once() runs every 120 seconds forever; ids do not change."""

    def watcher(self, octi):
        w = ApprovalWatcher.__new__(ApprovalWatcher)
        w.octi = octi
        return w

    def test_the_second_call_does_not_hit_opencti_again(self):
        octi = FakeOcti()
        w = self.watcher(octi)
        w._approved_filter()
        after_first = octi.reads
        w._approved_filter()
        self.assertEqual(octi.reads, after_first, "the id was re-resolved every pass")

    def test_the_cached_filter_still_carries_the_id(self):
        w = self.watcher(FakeOcti())
        self.assertEqual(w._approved_filter()["filters"][0]["values"], [LABEL_ID])

    def test_a_new_label_is_resolved_once_and_then_cached(self):
        octi = FakeOcti({APPROVED_LABEL: LABEL_ID, "other": "id-other"})
        w = self.watcher(octi)
        w._label_filter(APPROVED_LABEL)
        w._label_filter(APPROVED_LABEL, "other")   # resolves only "other"
        reads = octi.reads
        w._label_filter(APPROVED_LABEL, "other")
        self.assertEqual(octi.reads, reads)


class TheStartupGuardNowGuards(unittest.TestCase):
    def test_it_refuses_to_start_when_the_label_cannot_be_resolved(self):
        w = ApprovalWatcher.__new__(ApprovalWatcher)
        w.octi = FakeOcti({})
        w.log = lambda *a, **k: None
        with self.assertRaises(RuntimeError) as caught:
            w.verify_can_see_labels()
        self.assertIn("silently never find approvals", str(caught.exception))

    def test_it_passes_and_reports_the_id_when_the_label_resolves(self):
        logged = {}

        class Octi(FakeOcti):
            def __init__(self):
                super().__init__()
                self.stix_domain_object = self

            def list(self, filters=None, first=None):
                # The filter it is about to use must carry the id, not the text.
                assert filters["filters"][0]["values"] == [LABEL_ID]
                return []

        w = ApprovalWatcher.__new__(ApprovalWatcher)
        w.octi = Octi()
        w.log = lambda level, msg, **fields: logged.update(fields)
        w.verify_can_see_labels()
        self.assertEqual(logged.get("label_id"), LABEL_ID,
                         "the id must be logged: it is what the filter actually uses")


if __name__ == "__main__":
    unittest.main(verbosity=2)
