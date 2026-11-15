"""Secrets must not reach the raw archive or the dead-letter queue.

The normalizer refusing to put a password in the event is not enough: the
archive stores the ORIGINAL payload, and a dead-lettered message is kept in a
queue a human will read. Both paths are covered here.

    python tests/test_redaction.py
"""

from __future__ import annotations

import json
import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from app.redaction import REDACTED, is_secret_key, redact, redact_text  # noqa: E402

LEAK = {
    "source": "leakradar",
    "email": "ceo@corp.example.com",
    "username": "jdoe",
    "password": "Summer2026!",
    "domain": "vpn.corp.example.com",
    "breach": "Collection #1",
    "leak_date": "2026-01-15",
}


class TestKeyDetection(unittest.TestCase):
    def test_obvious_names(self):
        for key in ("password", "passwd", "pwd", "secret", "api_key", "token", "cookie", "cvv"):
            self.assertTrue(is_secret_key(key), key)

    def test_case_and_spelling_variants(self):
        for key in ("Password", "USER_PASSWORD", "smtp-passwd", "PasswordPlain", "clientSecret"):
            self.assertTrue(is_secret_key(key), key)

    def test_metadata_about_a_secret_is_not_a_secret(self):
        """password_strength is LeakRadar's 0-4 rating and drives severity;
        the substring rule would otherwise swallow it."""
        for key in ("password_strength", "has_password", "password_last_set", "password_age"):
            self.assertFalse(is_secret_key(key), key)
        # but the hash of a password IS sensitive - it is crackable
        self.assertTrue(is_secret_key("password_hash"))

    def test_leakradar_record_keeps_its_signal(self):
        record = {
            "source": "leakradar", "url": "https://vpn.corp.example.com/login",
            "username": "jdoe@corp.example.com", "password": "Summer2026!",
            "password_strength": 1, "unlocked": True, "is_email": True,
        }
        clean, count = redact(record, "leakradar")
        self.assertEqual(count, 1)
        self.assertEqual(clean["password"], REDACTED)
        self.assertEqual(clean["password_strength"], 1, "the strength rating was redacted")
        self.assertEqual(clean["username"], "jdoe@corp.example.com")
        self.assertEqual(clean["url"], "https://vpn.corp.example.com/login")

    def test_hashes_are_observables_not_secrets(self):
        """Redacting these would empty the events — they are the whole point."""
        for key in ("hash", "md5", "sha1", "sha256", "file_hash", "hashes"):
            self.assertFalse(is_secret_key(key), key)

    def test_ordinary_fields_untouched(self):
        for key in ("email", "domain", "username", "url", "title", "description", "breach"):
            self.assertFalse(is_secret_key(key), key)

    def test_per_source_fields(self):
        self.assertTrue(is_secret_key("raw_line", source="leakradar"))
        self.assertFalse(is_secret_key("raw_line", source="paste"))


class TestRedact(unittest.TestCase):
    def test_password_removed_everything_else_kept(self):
        clean, count = redact(LEAK, "leakradar")
        self.assertEqual(clean["password"], REDACTED)
        self.assertEqual(count, 1)
        for key in ("email", "username", "domain", "breach", "leak_date"):
            self.assertEqual(clean[key], LEAK[key])

    def test_original_is_not_mutated(self):
        """The event pipeline still needs the original in memory."""
        redact(LEAK, "leakradar")
        self.assertEqual(LEAK["password"], "Summer2026!")

    def test_nested_structures(self):
        payload = {
            "source": "x",
            "account": {"user": "a", "password": "p1"},
            "records": [
                {"email": "a@b.test", "password": "p2"},
                {"email": "c@d.test", "secret": "p3"},
            ],
        }
        clean, count = redact(payload)
        self.assertEqual(count, 3)
        self.assertEqual(clean["account"]["password"], REDACTED)
        self.assertEqual(clean["records"][0]["password"], REDACTED)
        self.assertEqual(clean["records"][1]["secret"], REDACTED)
        self.assertEqual(clean["records"][0]["email"], "a@b.test")

    def test_empty_values_not_counted(self):
        clean, count = redact({"password": "", "token": None, "email": "a@b.test"})
        self.assertEqual(count, 0)

    def test_file_hash_survives(self):
        payload = {"source": "paste", "md5": "d41d8cd98f00b204e9800998ecf8427e", "password": "x"}
        clean, _ = redact(payload)
        self.assertEqual(clean["md5"], "d41d8cd98f00b204e9800998ecf8427e")
        self.assertEqual(clean["password"], REDACTED)


class TestRedactText(unittest.TestCase):
    """The dead-letter path only ever has the message as text."""

    def test_valid_json(self):
        clean = redact_text(json.dumps(LEAK), "leakradar")
        parsed = json.loads(clean)
        self.assertEqual(parsed["password"], REDACTED)
        self.assertEqual(parsed["email"], LEAK["email"])

    def test_malformed_json_still_redacted(self):
        broken = '{"email": "a@b.test", "password": "Summer2026!", '   # truncated
        clean = redact_text(broken)
        self.assertNotIn("Summer2026!", clean)
        self.assertIn(REDACTED, clean)

    def test_empty_and_none(self):
        self.assertEqual(redact_text(""), "")
        self.assertEqual(redact_text(None), None)

    def test_non_json_text_without_secrets_unchanged(self):
        text = "this message has no source field"
        self.assertEqual(redact_text(text), text)


class TestArchivePath(unittest.TestCase):
    """End to end: what actually reaches MinIO and the dead-letter queue."""

    def setUp(self):
        from app.config import PipelineConfig
        from app.main import EventProcessor

        class CapturingStorage:
            mongo_available = False
            minio_available = False

            def __init__(self):
                self.archived = []

            def save_event(self, event_dict):
                return True

            def save_raw(self, event_id, source, raw):
                self.archived.append(raw)
                return f"s3://raw-data/{source}/{event_id}.json"

            def health(self):
                return {"mongo": False, "minio": False}

        class CapturingProducer:
            def __init__(self):
                self.published = []
                self.dead = []

            def publish_event(self, event_dict):
                self.published.append(event_dict)
                return True

            def publish_dead_letter(self, body, reason):
                self.dead.append(body)
                return True

        config = PipelineConfig()
        object.__setattr__(config, "assets_file", "/nonexistent")
        object.__setattr__(config, "store_raw", True)
        self.storage = CapturingStorage()
        self.producer = CapturingProducer()
        self.processor = EventProcessor(config, self.storage, self.producer)

    def test_password_never_reaches_the_archive(self):
        self.processor.process(dict(LEAK), json.dumps(LEAK))
        self.assertEqual(len(self.storage.archived), 1)
        archived = json.dumps(self.storage.archived[0])
        self.assertNotIn("Summer2026!", archived, "the password was written to the raw archive")
        self.assertIn(REDACTED, archived)
        # the rest of the payload must still be replayable
        self.assertIn("ceo@corp.example.com", archived)
        self.assertIn("Collection #1", archived)

    def test_event_itself_carries_only_the_flag(self):
        self.processor.process(dict(LEAK), json.dumps(LEAK))
        published = json.dumps(self.producer.published[0])
        self.assertNotIn("Summer2026!", published)
        self.assertIn('"has_password": true', published)

    def test_password_never_reaches_the_dead_letter_queue(self):
        broken = {"password": "Summer2026!", "title": "no source field here"}
        self.processor.process(broken, json.dumps(broken))
        self.assertEqual(len(self.producer.dead), 1)
        self.assertNotIn("Summer2026!", self.producer.dead[0])


if __name__ == "__main__":
    unittest.main(verbosity=2)
