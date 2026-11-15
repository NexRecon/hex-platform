"""One block, three readers, and only one of them knew the format.

WHAT HAPPENED
-------------
A point bought a real 408-line block. The log said:

    stanzas=1  stanzas_with_password=0  stanzas_with_url=0  unlabelled_lines=408
    matched=0
    "our asset is not named in any stanza of this block"

The asset WAS named, at line 147 of 408. 401 of the 408 lines were
`url:user:pass` combolist entries, and parse_ulp_lines() - which had existed
for days - reads them correctly.

The dispatch on format lived in matching_evidence() alone. The two functions
that decide whether anything is published, summarize_block() and
credentials_matching(), called parse_stanzas() unconditionally. So one block
was parsed three ways in a single pass and the two that mattered got nothing.

AND THE ALARM COULD NOT FIRE
----------------------------
    if not shape["stanzas"]:  ->  "the format changed"

parse_stanzas() returns ONE stanza containing the whole unlabelled file, never
zero. So the test was `if not 1`, and the guard written to catch a format
change was structurally incapable of catching one. It reported reassurance on
the single block in this project's history that needed it.

The honest question is not "how many stanzas" but "did anything come out with
a url or a username in it".
"""

from __future__ import annotations

import os
import sys
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from leakradar.stealer_log import (  # noqa: E402
    block_format,
    credentials_matching,
    matching_evidence,
    parse_block,
    summarize_block,
)

ASSET = "185.89.98.12"

# Shaped on the live block: ~99% of lines carry 2+ colons, none carry a label,
# no blank lines, and the asset appears once as a bare host with a port-like
# numeric password.
ULP = "\n".join(
    [f"https://host{i}.example.com/login:user{i}@mail.test:pw{i}" for i in range(146)]
    + [f"http://{ASSET}:user01@abc:1234"]
    + [f"https://site{i}.example.net/signin:name{i}:secret{i}" for i in range(261)]
)

STANZAS = """SOFT: Chrome
URL: https://185.89.98.12/admin
USER: admin@syriantec.com
PASS: hunter2

SOFT: Firefox
URL: https://other.example
USER: someone@else.test
PASS: xyzzy
"""


class TheFormatIsDetected(unittest.TestCase):
    def test_a_combolist_is_recognised(self):
        self.assertEqual(block_format(ULP), "ulp")

    def test_a_stealer_log_is_still_read_as_stanzas(self):
        self.assertEqual(block_format(STANZAS), "stanzas")

    def test_parse_block_reports_which_parser_ran(self):
        self.assertEqual(parse_block(ULP)[1], "ulp")
        self.assertEqual(parse_block(STANZAS)[1], "stanzas")


class EveryReaderUsesTheSameParser(unittest.TestCase):
    """The actual defect: three readers, one dispatch between them."""

    def test_summarize_block_reads_a_combolist_as_lines_not_as_one_blob(self):
        shape = summarize_block(ULP)
        self.assertEqual(shape["format"], "ulp")
        self.assertEqual(shape["stanzas"], 408, "408 lines must give 408 records, not 1")
        self.assertEqual(shape["stanzas_with_url"], 408)

    def test_credentials_matching_finds_the_asset_in_a_combolist(self):
        found = credentials_matching(ULP, ASSET)
        self.assertEqual(len(found), 1, "this returned 0 while the asset sat at line 147")
        self.assertIn(ASSET, found[0]["url"])

    def test_matching_evidence_agrees_with_credentials_matching(self):
        self.assertEqual(len(matching_evidence(ULP, ASSET)), len(credentials_matching(ULP, ASSET)))

    def test_all_three_still_agree_on_a_real_stealer_log(self):
        self.assertEqual(summarize_block(STANZAS)["format"], "stanzas")
        self.assertEqual(len(credentials_matching(STANZAS, ASSET)), 1)
        self.assertEqual(len(matching_evidence(STANZAS, ASSET)), 1)


class TheFormatAlarmCanActuallyFire(unittest.TestCase):
    def test_a_parsed_combolist_counts_as_parsed(self):
        self.assertTrue(summarize_block(ULP)["parsed_usefully"])

    def test_a_parsed_stealer_log_counts_as_parsed(self):
        self.assertTrue(summarize_block(STANZAS)["parsed_usefully"])

    def test_an_unreadable_block_is_reported_as_unparsed(self):
        # Prose with no structure: neither parser can make a record of it.
        junk = "\n".join(f"line {i} of something that is not a credential dump"
                         for i in range(50))
        shape = summarize_block(junk)
        self.assertFalse(shape["parsed_usefully"],
                         "an unreadable block must NOT report success")

    def test_the_old_test_would_have_passed_the_unreadable_block(self):
        junk = "\n".join(f"line {i} of something that is not a credential dump"
                         for i in range(50))
        shape = summarize_block(junk)
        self.assertGreater(shape["stanzas"], 0,
                           "parse_stanzas never returns zero, which is why "
                           "`if not stanzas` could not fire")
        self.assertFalse(shape["parsed_usefully"])


class NoPasswordEverLeavesInARecord(unittest.TestCase):
    """The rule that holds whatever the format is."""

    def test_a_combolist_record_carries_facts_about_the_password_not_the_password(self):
        record = credentials_matching(ULP, ASSET)[0]
        self.assertNotIn("password", record)
        self.assertNotIn("_text", record)
        self.assertTrue(record["has_password"])
        self.assertEqual(record["password_length"], 4)

    def test_the_password_value_appears_nowhere_in_the_record(self):
        record = credentials_matching(ULP, ASSET)[0]
        self.assertNotIn("1234", str({k: v for k, v in record.items()
                                      if k != "password_length"}))

    def test_the_summary_is_safe_to_log(self):
        # summarize_block output is passed straight into a log line.
        self.assertNotIn("1234", str(summarize_block(ULP)))


if __name__ == "__main__":
    unittest.main(verbosity=2)
