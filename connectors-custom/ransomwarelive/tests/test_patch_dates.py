"""Tests for the ransomware.live date-parsing overlay.

The bug being guarded against was invisible: the connector logged a successful
run, stored last_run, and imported nothing, because one unparseable date threw
inside the single try that wraps the whole item loop. So these tests check two
separate things:

  1. the patch applies to source shaped like upstream 6.2.18, and REFUSES
     (changing nothing) when it is shaped like anything else;
  2. the parser it installs actually handles the value that broke it in
     production - '2026-10-03T14:05:35.886097+00:00'.

No network, no docker, no pycti: the fixture below reproduces the three call
sites and the import block, which is all the patcher looks at.
"""

from __future__ import annotations

import datetime as dt
import subprocess
import sys
import unittest
from datetime import datetime
from pathlib import Path
from tempfile import TemporaryDirectory

PATCHER = Path(__file__).resolve().parent.parent / "patch_dates.py"

# Shaped like upstream 6.2.18: same import block, same three strptime sites,
# including the multi-line one, at the same indentation.
UPSTREAM_FIXTURE = '''\
import datetime as dt
import os
import sys
import time
from datetime import datetime


class RansomwareAPIConnector:
    def build_report(self, item):
        return dict(
            published=datetime.strptime(item.get("published"), "%Y-%m-%d %H:%M:%S.%f"),
            created=datetime.strptime(item.get("discovered"), "%Y-%m-%d %H:%M:%S.%f"),
        )

    def collect_intelligence(self, response_json, last_run):
        stix_objects = []
        try:
            for item in response_json:

                    created = datetime.strptime(
                        item.get("discovered"), "%Y-%m-%d %H:%M:%S.%f"
                    )

                    if last_run is None:
                        time_diff = 1
        except Exception as e:
            self.helper.log_error(str(e))
        return stix_objects
'''


def run_patcher(path: Path):
    return subprocess.run(
        [sys.executable, str(PATCHER), str(path)],
        capture_output=True,
        text=True,
    )


def load_helper(source: str):
    """Execute only the installed helper, with the imports upstream provides."""
    start = source.index("def _osint_parse_dt")
    body = source[start:]
    # The helper ends at the next top-level statement.
    for terminator in ("\nclass ", "\ndef "):
        if terminator in body:
            body = body[: body.index(terminator)]
    namespace: dict = {"dt": dt, "datetime": datetime}
    exec(body, namespace)
    return namespace["_osint_parse_dt"]


class PatcherAppliesToUpstreamShape(unittest.TestCase):
    def setUp(self):
        self.tmp = TemporaryDirectory()
        self.path = Path(self.tmp.name) / "ransomConn.py"
        self.path.write_text(UPSTREAM_FIXTURE, encoding="utf-8")

    def tearDown(self):
        self.tmp.cleanup()

    def test_patch_succeeds_and_rewrites_all_three_call_sites(self):
        result = run_patcher(self.path)
        self.assertEqual(result.returncode, 0, result.stderr)
        patched = self.path.read_text(encoding="utf-8")
        self.assertEqual(patched.count("_osint_parse_dt(item.get("), 3)
        self.assertNotIn('"%Y-%m-%d %H:%M:%S.%f"', patched.split("def _osint_parse_dt")[0])

    def test_patch_is_idempotent(self):
        self.assertEqual(run_patcher(self.path).returncode, 0)
        first = self.path.read_text(encoding="utf-8")
        second_run = run_patcher(self.path)
        self.assertEqual(second_run.returncode, 0)
        self.assertIn("already patched", second_run.stdout)
        self.assertEqual(self.path.read_text(encoding="utf-8"), first)

    def test_patched_source_still_compiles(self):
        self.assertEqual(run_patcher(self.path).returncode, 0)
        compile(self.path.read_text(encoding="utf-8"), str(self.path), "exec")


class PatcherFailsClosed(unittest.TestCase):
    """Every one of these must leave the file byte-identical."""

    def _refuses(self, source: str, expect_in_stderr: str):
        with TemporaryDirectory() as tmp:
            path = Path(tmp) / "ransomConn.py"
            path.write_text(source, encoding="utf-8")
            before = path.read_bytes()
            result = run_patcher(path)
            self.assertEqual(result.returncode, 1, "should have refused:\n" + result.stdout)
            self.assertIn(expect_in_stderr, result.stderr)
            self.assertEqual(path.read_bytes(), before, "refused but still wrote the file")

    def test_refuses_when_an_anchor_is_missing(self):
        self._refuses(
            UPSTREAM_FIXTURE.replace(
                'datetime.strptime(item.get("published"), "%Y-%m-%d %H:%M:%S.%f")',
                'datetime.strptime(item.get("published"), "%Y-%m-%dT%H:%M:%S")',
            ),
            "anchor appears 0 times",
        )

    def test_refuses_when_an_anchor_is_duplicated(self):
        extra = '        x = datetime.strptime(item.get("discovered"), "%Y-%m-%d %H:%M:%S.%f")\n'
        self._refuses(UPSTREAM_FIXTURE + extra, "anchor appears 2 times")

    def test_refuses_when_the_import_block_changed(self):
        self._refuses(
            UPSTREAM_FIXTURE.replace("from datetime import datetime", "import datetime"),
            "insertion point",
        )

    def test_refuses_a_missing_file(self):
        with TemporaryDirectory() as tmp:
            result = run_patcher(Path(tmp) / "nope.py")
            self.assertEqual(result.returncode, 1)
            self.assertIn("not a file", result.stderr)


class InstalledParserHandlesRealValues(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = TemporaryDirectory()
        path = Path(cls.tmp.name) / "ransomConn.py"
        path.write_text(UPSTREAM_FIXTURE, encoding="utf-8")
        result = run_patcher(path)
        assert result.returncode == 0, result.stderr
        cls.parse = staticmethod(load_helper(path.read_text(encoding="utf-8")))

    @classmethod
    def tearDownClass(cls):
        cls.tmp.cleanup()

    def test_the_exact_value_from_the_production_log(self):
        # This is verbatim what ransomware.live returned when the connector
        # discarded a whole batch and reported success.
        got = self.parse("2026-10-03T14:05:35.886097+00:00")
        self.assertEqual(got, datetime(2026, 10, 3, 14, 5, 35, 886097))
        self.assertIsNone(got.tzinfo, "downstream calls .timestamp(); must stay naive")

    def test_the_old_format_still_works(self):
        self.assertEqual(
            self.parse("2026-10-03 14:05:35.886097"),
            datetime(2026, 10, 3, 14, 5, 35, 886097),
        )

    def test_a_non_utc_offset_is_converted_not_discarded(self):
        self.assertEqual(
            self.parse("2026-10-03T17:05:35+03:00"),
            datetime(2026, 10, 3, 14, 5, 35),
        )

    def test_formats_without_microseconds(self):
        self.assertEqual(self.parse("2026-10-03 14:05:35"), datetime(2026, 10, 3, 14, 5, 35))
        self.assertEqual(self.parse("2026-10-03T14:05:35"), datetime(2026, 10, 3, 14, 5, 35))

    def test_a_datetime_passes_through(self):
        self.assertEqual(
            self.parse(datetime(2026, 10, 3, 14, 5, 35)),
            datetime(2026, 10, 3, 14, 5, 35),
        )

    def test_an_unparseable_value_raises_rather_than_inventing_a_date(self):
        # A guessed timestamp would be filed as threat intelligence. The
        # connector must fail loudly instead.
        for bad in (None, "", "   ", "not a date", "03/10/2026", "2026-13-45"):
            with self.subTest(value=bad):
                with self.assertRaises(ValueError):
                    self.parse(bad)


if __name__ == "__main__":
    unittest.main(verbosity=2)
