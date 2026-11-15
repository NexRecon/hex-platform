"""Tests for the extraction layer on its own.

Extraction is testable without a source, an event or a pipeline — that is the
whole point of separating it from normalization. Everything here runs on a
plain string.

    python tests/test_extractors.py
"""

from __future__ import annotations

import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from app.extractors import extract, registered  # noqa: E402
from app.validator import set_lab_mode  # noqa: E402


def values(pairs, type_):
    return [value for kind, value in pairs if kind == type_]


class TestRegistry(unittest.TestCase):
    def test_every_extractor_declares_itself(self):
        types = {e.type for e in registered()}
        self.assertTrue(
            {"url", "onion", "email", "ipv4", "md5", "sha1", "sha256", "cve", "btc_address", "domain"} <= types
        )

    def test_order_is_meaningful(self):
        """The domain extractor must run last, and onion/email before it."""
        order = {e.type: e.order for e in registered()}
        self.assertGreater(order["domain"], order["email"])
        self.assertGreater(order["domain"], order["onion"])
        self.assertGreater(order["domain"], order["url"])


class TestEachType(unittest.TestCase):
    def test_email(self):
        found = extract("write to Ops.Team+alerts@Corp-Mail.org today")
        self.assertEqual(values(found, "email"), ["ops.team+alerts@corp-mail.org"])

    def test_url_strips_sentence_punctuation(self):
        found = extract("see https://evil-site.ru/path?a=1, then leave.")
        self.assertEqual(values(found, "url"), ["https://evil-site.ru/path?a=1"])

    def test_onion_v2_and_v3(self):
        v3 = "a" * 56 + ".onion"
        found = extract(f"mirrors: abcdefghij234567.onion and {v3}")
        self.assertIn("abcdefghij234567.onion", values(found, "onion"))
        self.assertIn(v3, values(found, "onion"))

    def test_hashes_split_by_length(self):
        found = extract(f"{'a' * 32} {'b' * 40} {'c' * 64}")
        self.assertEqual(values(found, "md5"), ["a" * 32])
        self.assertEqual(values(found, "sha1"), ["b" * 40])
        self.assertEqual(values(found, "sha256"), ["c" * 64])

    def test_cve_is_uppercased(self):
        found = extract("exploit for cve-2024-3400 on sale")
        self.assertEqual(values(found, "cve"), ["CVE-2024-3400"])

    def test_bitcoin_wallets(self):
        found = extract("pay 1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa now")
        self.assertEqual(values(found, "btc_address"), ["1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa"])

    def test_public_ip_kept_private_dropped(self):
        found = extract("hosts 45.33.32.156 and 192.168.1.5 and 10.0.0.9")
        self.assertEqual(values(found, "ipv4"), ["45.33.32.156"])


class TestOrderingRules(unittest.TestCase):
    """The reason order exists: one host must be filed once, as what it is."""

    def test_email_domain_is_not_also_a_bare_domain(self):
        found = extract("contact admin@victim-corp.org")
        self.assertEqual(values(found, "email"), ["admin@victim-corp.org"])
        self.assertNotIn("victim-corp.org", values(found, "domain"))

    def test_onion_is_not_also_a_domain(self):
        found = extract("mirror abcdefghij234567.onion")
        self.assertEqual(values(found, "domain"), [])

    def test_url_host_is_also_recorded_as_a_domain(self):
        """Deliberate: the domain is what links two events sharing a host."""
        found = extract("see https://evil-site.ru/one")
        self.assertIn("https://evil-site.ru/one", values(found, "url"))
        self.assertIn("evil-site.ru", values(found, "domain"))

    def test_file_names_are_not_domains(self):
        found = extract("attached report.pdf, dump.sql and creds.txt")
        self.assertEqual(values(found, "domain"), [])


class TestHygiene(unittest.TestCase):
    def test_duplicates_removed_across_texts(self):
        found = extract("host 45.33.32.156", "again 45.33.32.156", "and 45.33.32.156")
        self.assertEqual(values(found, "ipv4"), ["45.33.32.156"])

    def test_empty_input(self):
        self.assertEqual(extract(), [])
        self.assertEqual(extract("", "   ", None or ""), [])

    def test_malformed_values_rejected(self):
        found = extract("999.999.999.999 and not-an-email@ and http://")
        self.assertEqual(values(found, "ipv4"), [])
        self.assertEqual(values(found, "email"), [])

    def test_long_text_does_not_explode(self):
        blob = ("lorem ipsum 45.33.32.156 dolor sit amet " * 500)
        found = extract(blob)
        self.assertEqual(values(found, "ipv4"), ["45.33.32.156"])


class TestLabModeAppliesToExtraction(unittest.TestCase):
    """Extraction obeys the lab rule at the point of discovery, so junk never
    even becomes an observable."""

    def setUp(self):
        set_lab_mode(True)

    def tearDown(self):
        set_lab_mode(False)

    def test_only_lab_safe_values_survive(self):
        found = extract(
            "lab host 203.0.113.10 vs real 8.8.8.8, "
            "lab mail a@corp.example.com vs real b@gmail.com, "
            "lab site x.example vs real evil.ru"
        )
        self.assertEqual(values(found, "ipv4"), ["203.0.113.10"])
        self.assertEqual(values(found, "email"), ["a@corp.example.com"])
        self.assertIn("x.example", values(found, "domain"))
        self.assertNotIn("evil.ru", values(found, "domain"))

    def test_hashes_and_cves_are_not_network_reachable(self):
        found = extract(f"{'a' * 64} and CVE-2024-3400")
        self.assertEqual(values(found, "sha256"), ["a" * 64])
        self.assertEqual(values(found, "cve"), ["CVE-2024-3400"])


if __name__ == "__main__":
    unittest.main(verbosity=2)
