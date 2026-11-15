"""Tests for notifications.

The two things that make a notifier either useful or hated:

  * it does not leak. A message crosses networks and lands in someone's chat
    history; a password in it is a second leak caused by the tool meant to
    report the first.
  * it does not cry wolf. Twice for one finding, or fifty in a minute, and the
    person turns it off - after which the platform is silent and nobody knows.

Everything below is about those two, plus the rule that a notification failure
must never become a pipeline failure.
"""

from __future__ import annotations

import unittest
from datetime import datetime, timedelta, timezone

from app import notify
from app.notify import Notifier, build_message, scrub


def event(priority="urgent", **kw):
    e = {
        "id": kw.pop("id", "evt-1"),
        "title": kw.pop("title", "syriantec.com found in leaked file"),
        "source": "leakradar",
        "observed_at": "2026-10-01T00:00:00Z",
        "risk": {"matched_assets": ["syriantec.com"], "score": 31},
        "assessment": {
            "handling_priority": priority,
            "technical_severity": kw.pop("severity", "high"),
            "asset_applicability": kw.pop("applies", "confirmed"),
            "information_type": "credential_pair",
        },
    }
    e.update(kw)
    return e


class FakeDb:
    """Just enough Mongo for the dedupe and the cap."""

    def __init__(self):
        self.rows = {}
        self.notifications = self

    def count_documents(self, query, limit=None):
        if "_id" in query:
            return 1 if query["_id"] in self.rows else 0
        since = (query.get("at") or {}).get("$gte")
        return sum(1 for r in self.rows.values() if not since or r["at"] >= since)

    def update_one(self, flt, update, upsert=False):
        self.rows[flt["_id"]] = update["$set"]


class MessagesCarryNoSecrets(unittest.TestCase):
    def test_the_message_has_what_a_person_needs(self):
        text = build_message(event(), "http://127.0.0.1:8090")
        for needle in ("عاجلة", "syriantec.com", "مرتفعة", "مؤكد", "leakradar"):
            self.assertIn(needle, text)

    def test_a_password_anywhere_in_the_event_never_reaches_the_message(self):
        e = event()
        e["meta"] = {"password": "Zq7!secret", "_text": "URL: x\nPASS: Zq7!secret"}
        e["evidence"] = [{"payload": {"record": {"password": "Zq7!secret"}}}]
        text = build_message(e)
        self.assertNotIn("Zq7!secret", text)
        self.assertNotIn("PASS", text)

    def test_the_message_says_where_the_content_is_instead_of_carrying_it(self):
        self.assertIn("لا يُرسل في الإشعار", build_message(event()))

    def test_scrub_refuses_a_message_containing_a_forbidden_word(self):
        self.assertEqual(scrub("here is the password: x"), "")
        self.assertEqual(scrub("Authorization: Bearer abc"), "")
        self.assertNotEqual(scrub("اكتشاف عاجل على syriantec.com"), "")

    def test_a_title_that_itself_contains_a_secret_is_blocked_not_trimmed(self):
        # If a source ever puts a credential in a title, the whole message is
        # dropped rather than partially sent.
        self.assertEqual(build_message(event(title="leak password dump")), "")


class ItOnlyFiresForDecisions(unittest.TestCase):
    def test_urgent_fires(self):
        self.assertTrue(Notifier(FakeDb(), dry_run=True).wants(event("urgent")))

    def test_everything_else_does_not(self):
        n = Notifier(FakeDb(), dry_run=True)
        for p in ("high", "normal", "track", "needs_verification", ""):
            with self.subTest(priority=p):
                self.assertFalse(n.wants(event(p)))

    def test_an_event_with_no_assessment_does_not_fire(self):
        e = event()
        del e["assessment"]
        self.assertFalse(Notifier(FakeDb(), dry_run=True).wants(e))

    def test_the_set_is_configurable(self):
        n = Notifier(FakeDb(), on=("urgent", "high"), dry_run=True)
        self.assertTrue(n.wants(event("high")))


class ItNeverFiresTwice(unittest.TestCase):
    def test_second_call_for_the_same_event_is_silent(self):
        db = FakeDb()
        n = Notifier(db, dry_run=True)
        self.assertTrue(n.notify(event(id="evt-x")))
        self.assertFalse(n.notify(event(id="evt-x")))

    def test_a_different_event_still_fires(self):
        db = FakeDb()
        n = Notifier(db, dry_run=True)
        self.assertTrue(n.notify(event(id="a")))
        self.assertTrue(n.notify(event(id="b")))

    def test_a_dedupe_lookup_failure_suppresses_rather_than_duplicates(self):
        class Broken(FakeDb):
            def count_documents(self, *a, **k):
                raise RuntimeError("mongo is down")
        self.assertTrue(Notifier(Broken(), dry_run=True).already_sent("x"))


class ItDoesNotFlood(unittest.TestCase):
    def test_above_the_cap_it_stops(self):
        db = FakeDb()
        n = Notifier(db, hourly_cap=3, dry_run=True)
        fired = sum(1 for i in range(10) if n.notify(event(id=f"e{i}")))
        self.assertEqual(fired, 3)

    def test_it_sends_one_summary_at_the_cap_and_then_nothing(self):
        db = FakeDb()
        n = Notifier(db, hourly_cap=2, dry_run=True)
        for i in range(6):
            n.notify(event(id=f"e{i}"))
        caps = [k for k in db.rows if k.startswith("_cap_")]
        self.assertEqual(len(caps), 1, "exactly one cap notice, not one per event")

    def test_old_notifications_do_not_count_against_the_hour(self):
        db = FakeDb()
        old = (datetime.now(timezone.utc) - timedelta(hours=5)).isoformat()
        for i in range(20):
            db.rows[f"old{i}"] = {"at": old}
        n = Notifier(db, hourly_cap=3, dry_run=True)
        self.assertTrue(n.notify(event(id="fresh")))


class AFailureHereIsNeverThePipelinesFailure(unittest.TestCase):
    def test_a_channel_that_raises_does_not_propagate(self):
        original = notify.CHANNELS
        def boom(_text):
            raise RuntimeError("network on fire")
        notify.CHANNELS = (("boom", boom),)
        try:
            n = Notifier(FakeDb())
            n.dry_run = False
            self.assertFalse(n.notify(event(id="evt-boom")))   # no exception
        finally:
            notify.CHANNELS = original

    def test_a_broken_db_does_not_propagate(self):
        class Broken:
            notifications = None
            def count_documents(self, *a, **k):
                raise RuntimeError("down")
            def update_one(self, *a, **k):
                raise RuntimeError("down")
        self.assertFalse(Notifier(Broken(), dry_run=True).notify(event(id="z")))

    def test_no_configured_channel_is_not_an_error(self):
        import os
        for key in ("TELEGRAM_BOT_TOKEN", "TELEGRAM_CHAT_ID", "SLACK_WEBHOOK_URL", "ALERT_WEBHOOK_URL"):
            os.environ.pop(key, None)
        n = Notifier(FakeDb())
        n.dry_run = False
        self.assertFalse(n.notify(event(id="nochan")))
        self.assertEqual(notify.configured_channels(), [])


if __name__ == "__main__":
    unittest.main(verbosity=2)
