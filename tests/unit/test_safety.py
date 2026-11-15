"""Redaction and URL checks (collectors/framework/safety.py)."""
import unittest

from collectors.framework import EgressBlocked, check_url, redact


class Redaction(unittest.TestCase):

    def test_credential_shapes_are_masked(self):
        cases = {
            "admin:Sup3rS3cretPass": "admin:[REDACTED_SECRET]",
            "AKIAIOSFODNN7EXAMPLE": "[REDACTED_AWS_KEY]",
            "password = hunter22": "password=[REDACTED_SECRET]",
            "4111 1111 1111 1111": "[REDACTED_CARD]",
        }
        for raw, masked in cases.items():
            with self.subTest(raw=raw):
                self.assertEqual(redact(raw), masked)

    def test_indicators_survive(self):
        # redaction runs before IOC extraction, so it must leave host:port and URLs alone
        for text in ("c2.example:8443", "198.51.100.7:443", "http://c2.example:8080/gate"):
            with self.subTest(text=text):
                self.assertEqual(redact(text), text)


class CheckUrl(unittest.TestCase):
    ONION = "http://" + "a" * 56 + ".onion/"

    def test_onion_needs_an_explicit_opt_in(self):
        with self.assertRaisesRegex(EgressBlocked, "onion"):
            check_url(self.ONION, None, allow_onion=False)
        self.assertEqual(check_url(self.ONION, None, allow_onion=True), self.ONION)

    def test_only_http_and_https(self):
        for url in ("file:///etc/hosts", "ftp://files.lab.example/x", "gopher://lab.example/"):
            with self.subTest(url=url), self.assertRaisesRegex(EgressBlocked, "scheme not allowed"):
                check_url(url)

    def test_private_and_loopback_addresses_are_refused(self):
        for url in ("http://127.0.0.1/", "http://10.1.2.3/", "http://169.254.169.254/latest/"):
            with self.subTest(url=url), self.assertRaisesRegex(EgressBlocked, "inside the lab"):
                check_url(url)


if __name__ == "__main__":
    unittest.main()
