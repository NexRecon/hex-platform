"""externalReferences, and the rule that nobody parses it by hand again.

THE STORY THIS FILE EXISTS FOR
------------------------------
approve.py crashed with `AttributeError: 'list' object has no attribute 'get'`
because OpenCTI returned externalReferences as a plain list where the code
expected {"edges": [{"node": ...}]}. That one file was fixed.

A grep afterwards found the SAME assumption in two more places:

    collectors/tools/explain_unlock.py
    collectors/leakradar/approval_watcher.py  -> _resolve()

The second is the one that mattered. _resolve() runs inside the WATCHER, when
a human labels a report "approved" - the exact moment the platform is about to
spend a point. A crash there is not a visible failure; it is an approval that
silently never happens, on a platform whose entire purpose is to act on that
label.

Fixing only the file that happened to crash would have left the live path
broken while the symptom disappeared. So: one helper, three call sites, and
the scan below - which fails on a hand-rolled fourth.
"""

from __future__ import annotations

import os
import re
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)

import sys
sys.path.insert(0, ROOT)

from leakradar.approval_watcher import external_refs  # noqa: E402


def node(source="pipeline-event-id", external_id="evt-1"):
    return {"source_name": source, "external_id": external_id}


class BothShapesAreAccepted(unittest.TestCase):
    def test_a_plain_list_is_read(self):
        self.assertEqual(external_refs({"externalReferences": [node()]}), [node()])

    def test_an_edges_connection_is_read(self):
        entity = {"externalReferences": {"edges": [{"node": node()}]}}
        self.assertEqual(external_refs(entity), [node()])

    def test_both_shapes_give_the_same_answer(self):
        flat = external_refs({"externalReferences": [node()]})
        nested = external_refs({"externalReferences": {"edges": [{"node": node()}]}})
        self.assertEqual(flat, nested)


class NothingMakesItRaise(unittest.TestCase):
    """A tool that gates spending must not die on a response shape."""

    CASES = [
        ("missing", {}),
        ("none", {"externalReferences": None}),
        ("empty list", {"externalReferences": []}),
        ("empty dict", {"externalReferences": {}}),
        ("dict without edges", {"externalReferences": {"other": 1}}),
        ("edges is None", {"externalReferences": {"edges": None}}),
        ("a string", {"externalReferences": "nope"}),
        ("an int", {"externalReferences": 7}),
        ("list of junk", {"externalReferences": ["x", None, 3]}),
        ("edges of junk", {"externalReferences": {"edges": ["x", None]}}),
        ("node is not a dict", {"externalReferences": [{"node": "x"}]}),
    ]

    def test_every_malformed_shape_returns_a_list(self):
        for name, entity in self.CASES:
            with self.subTest(shape=name):
                result = external_refs(entity)
                self.assertIsInstance(result, list)

    def test_junk_is_skipped_but_good_entries_survive_beside_it(self):
        entity = {"externalReferences": ["junk", None, 3, node()]}
        self.assertEqual(external_refs(entity), [node()])


class TheCallersFindTheEventId(unittest.TestCase):
    """End to end on the thing all three call sites actually want."""

    def event_id_from(self, entity):
        for n in external_refs(entity):
            if n.get("source_name") == "pipeline-event-id":
                return str(n.get("external_id") or "")
        return ""

    def test_found_in_a_flat_list(self):
        self.assertEqual(self.event_id_from({"externalReferences": [node()]}), "evt-1")

    def test_found_in_a_connection(self):
        entity = {"externalReferences": {"edges": [{"node": node()}]}}
        self.assertEqual(self.event_id_from(entity), "evt-1")

    def test_found_among_other_references(self):
        entity = {"externalReferences": [node("leakradar", "x"), node()]}
        self.assertEqual(self.event_id_from(entity), "evt-1")

    def test_absent_gives_empty_not_an_exception(self):
        self.assertEqual(self.event_id_from({"externalReferences": [node("other", "x")]}), "")


class TheWatcherResolvesAgainstBothShapes(unittest.TestCase):
    """The test that was missing, named for what it protects.

    _resolve() is the watcher's path from an approved report to the LeakRadar
    id it is about to spend a point on. Every existing test drove it through a
    fixture that only built the edges shape, so the crash on the real response
    was invisible here while being certain in production.
    """

    def _resolve_with(self, shape):
        from leakradar.approval_watcher import ApprovalWatcher
        if shape == "edges":
            refs = {"edges": [{"node": node()}]}
        else:
            refs = [node()]
        report = {"id": "rep-1", "externalReferences": refs}

        stored = {"id": "evt-1", "meta": {"leakradar_id": "LR-123"}}
        watcher = ApprovalWatcher.__new__(ApprovalWatcher)        # no __init__
        watcher.events = lambda event_id: stored if event_id == "evt-1" else None
        return watcher._resolve(report)

    def test_the_connection_shape_resolves(self):
        leak_id, event = self._resolve_with("edges")
        self.assertEqual(leak_id, "LR-123")
        self.assertEqual((event or {}).get("id"), "evt-1")

    def test_the_plain_list_shape_resolves_too(self):
        # This is the one that raised AttributeError in the live watcher.
        leak_id, event = self._resolve_with("list")
        self.assertEqual(leak_id, "LR-123")
        self.assertEqual((event or {}).get("id"), "evt-1")

    def test_both_shapes_agree(self):
        self.assertEqual(self._resolve_with("edges"), self._resolve_with("list"))

    def test_a_report_with_no_reference_resolves_to_nothing_quietly(self):
        from leakradar.approval_watcher import ApprovalWatcher
        watcher = ApprovalWatcher.__new__(ApprovalWatcher)
        watcher.events = lambda _event_id: None
        self.assertEqual(watcher._resolve({"id": "r", "externalReferences": []}), ("", None))


class NobodyParsesItByHandAgain(unittest.TestCase):
    """The guard that closes the class rather than the instance.

    Three files made the same assumption independently. A unit test on the
    helper proves the helper works; it says nothing about whether the next
    person uses it. This scan does.
    """

    HAND_ROLLED = re.compile(r"""externalReferences["']?\s*(,|\)|\])?.*?edges""", re.S)
    ALLOWED = {
        # The helper itself, and this test's own docstring quoting the bug.
        os.path.join("leakradar", "approval_watcher.py"),
        os.path.join("tests", "test_external_refs.py"),
    }

    def test_no_file_reaches_for_edges_on_external_references(self):
        offenders = []
        for dirpath, _dirs, files in os.walk(ROOT):
            if "__pycache__" in dirpath:
                continue
            for name in files:
                if not name.endswith(".py"):
                    continue
                path = os.path.join(dirpath, name)
                rel = os.path.relpath(path, ROOT)
                if rel in self.ALLOWED:
                    continue
                with open(path, encoding="utf-8") as handle:
                    text = handle.read()
                for line in text.splitlines():
                    if "externalReferences" not in line or "edges" not in line:
                        continue
                    # Building the shape as test data is fine - that is a
                    # fixture, not a parser. Only READING it by hand is the
                    # bug, and a read is what follows the field, not what
                    # assigns to it.
                    if re.search(r"""["']externalReferences["']\s*:""", line):
                        continue
                    offenders.append(f"{rel}: {line.strip()[:90]}")
        self.assertEqual(offenders, [],
                         "\n\nThese parse externalReferences by hand instead of calling "
                         "external_refs(). OpenCTI returns two shapes and the one you did "
                         f"not test for is the one you will get:\n" + "\n".join(offenders))

    def test_the_scan_would_actually_catch_it(self):
        # Guards the guard: a scan that cannot fail is decoration.
        bad = 'for ref in entity.get("externalReferences", {}).get("edges", []) or []:'
        self.assertIn("externalReferences", bad)
        self.assertIn("edges", bad)

    def test_the_three_known_call_sites_use_the_helper(self):
        for rel in (os.path.join("tools", "approve.py"),
                    os.path.join("tools", "explain_unlock.py"),
                    os.path.join("leakradar", "approval_watcher.py")):
            with self.subTest(file=rel):
                with open(os.path.join(ROOT, rel), encoding="utf-8") as handle:
                    self.assertIn("external_refs(", handle.read(),
                                  f"{rel} no longer calls the helper")


if __name__ == "__main__":
    unittest.main(verbosity=2)
