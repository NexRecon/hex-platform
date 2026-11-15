"""IOC extraction and source dates (collectors/framework/extract.py)."""
import unittest

from collectors.framework import extract_iocs, iso_timestamp


class IsoTimestamp(unittest.TestCase):
    """ti-observables accepts ISO 8601 only; anything else rejects the document."""

    def test_rss_pubdate(self):
        self.assertEqual(iso_timestamp("Mon, 21 Sep 2026 06:00:00 GMT"),
                         "2026-09-21T06:00:00+00:00")

    def test_rfc822_offset_is_converted_to_utc(self):
        self.assertEqual(iso_timestamp("Mon, 21 Sep 2026 09:00:00 +0300"),
                         "2026-09-21T06:00:00+00:00")

    def test_atom_z_suffix(self):
        self.assertEqual(iso_timestamp("2026-09-20T10:00:00Z"), "2026-09-20T10:00:00+00:00")

    def test_naive_iso_is_taken_as_utc(self):
        self.assertEqual(iso_timestamp("2026-09-20T10:00:00"), "2026-09-20T10:00:00+00:00")

    def test_telegram_unix_seconds(self):
        self.assertEqual(iso_timestamp(1789970400), "2026-09-21T06:00:00+00:00")

    def test_unparseable_gives_none(self):
        for value in (None, "", "yesterday-ish", "32 Foo 2026"):
            with self.subTest(value=value):
                self.assertIsNone(iso_timestamp(value))


class ExtractIocs(unittest.TestCase):

    def test_defanged_values_are_refanged(self):
        found = extract_iocs("C2 at hxxp://c2-panel[.]example/gate.php, mail ops[at]lab[.]test")
        self.assertIn({"ioc_type": "url", "value": "http://c2-panel.example/gate.php"}, found)
        self.assertIn({"ioc_type": "email", "value": "ops@lab.test"}, found)

    def test_domain_inside_a_url_or_email_is_not_repeated(self):
        found = extract_iocs("http://c2-panel.example/x and ops@lab.test")
        values = {i["value"] for i in found if i["ioc_type"] == "domain"}
        self.assertEqual(values, set())

    def test_hashes_and_addresses(self):
        md5, sha256 = "0" * 31 + "1", "a" * 63 + "b"
        found = extract_iocs(f"{md5} {sha256} 198.51.100.7")
        self.assertIn({"ioc_type": "md5", "value": md5}, found)
        self.assertIn({"ioc_type": "sha256", "value": sha256}, found)
        self.assertIn({"ioc_type": "ipv4", "value": "198.51.100.7"}, found)



def values(text):
    return [i["value"] for i in extract_iocs(text)]


class ChatText(unittest.TestCase):
    """What Telegram clients, Arabic ones especially, put around an indicator."""

    def test_direction_marks_and_zero_width_characters_are_ignored(self):
        for text in ("\u200fevil-test-domain.net", "\u200eevil-test-domain.net\u200e",
                     "evil-test-domain\u200b.net", "evil\u200d-test-domain.net\ufeff"):
            self.assertEqual(values(text), ["evil-test-domain.net"], repr(text))

    def test_lookalike_dots_are_dots(self):
        for text in ("evil-test-domain\uff0enet", "evil-test-domain\u06d4net",
                     "evil-test-domain\u3002net"):
            self.assertEqual(values(text), ["evil-test-domain.net"], repr(text))

    def test_an_arabic_word_touching_the_domain_does_not_cut_it(self):
        self.assertEqual(values("\u0627\u062e\u062a\u0628\u0627\u0631evil-test-domain.net"),
                         ["evil-test-domain.net"])
        self.assertEqual(values("\u0647\u0630\u0627 \u0645\u0624\u0634\u0631: 45.95.147.236\u0644\u0644\u062a\u062c\u0631\u0628\u0629"),
                         ["45.95.147.236"])


class Tlds(unittest.TestCase):

    def test_common_and_country_tlds_are_domains(self):
        for d in ("login-update.site", "cdn-sync.online", "pay-check.shop", "mail-box.me",
                  "c2-panel.ir", "invoice-portal.sa", "secure-files.de"):
            self.assertEqual(values(f"seen at {d} today"), [d], d)

    def test_file_names_are_not_domains(self):
        self.assertEqual(values("run setup.py, then install.sh, see README.md and lib.so"), [])


if __name__ == "__main__":
    unittest.main()
