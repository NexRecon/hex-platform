"""The MISP publisher (misp/publisher.py): mapping, MISP answers, watermark."""
import unittest
from datetime import datetime, timedelta, timezone
from unittest import mock

import requests

from misp.publisher import (Misp, PublishError, Store, attribute, event, event_uuid,
                            publish_once)
from tests.fakes import FakeCollection, stored_event

NOW = datetime(2026, 9, 21, 12, 0, tzinfo=timezone.utc)


def envelope(ioc_type, value, *, at=NOW, **kwargs):
    return stored_event(ioc_type, value, at=at, **kwargs)


# ------------------------------------------------------------------ fakes

class FakeMisp:
    """Behaves like MISP towards the publisher: dedups attributes by UUID."""

    def __init__(self, fail_on_event=None):
        self.events, self.attributes = {}, {}
        self.fail_on_event = fail_on_event

    def ensure_event(self, body):
        ev = body["Event"]
        if ev["uuid"] == self.fail_on_event:
            self.fail_on_event = None                 # fail once, like an outage
            raise PublishError("MISP went away")
        created = ev["uuid"] not in self.events
        self.events.setdefault(ev["uuid"], ev)
        return created

    def add_attributes(self, ev_uuid, attributes):
        stored = self.attributes.setdefault(ev_uuid, {})
        duplicates = sum(a["uuid"] in stored for a in attributes)
        for a in attributes:
            stored.setdefault(a["uuid"], a)
        return len(attributes) - duplicates, duplicates, []


def store(*docs):
    return Store({"ingest_events": FakeCollection(docs), "publisher_state": FakeCollection()})


# ------------------------------------------------------------------ mapping

class Mapping(unittest.TestCase):

    def test_each_ioc_type_has_its_misp_type(self):
        cases = {"ipv4": ("198.51.100.7", "ip-dst", "Network activity"),
                 "domain": ("c2.example", "domain", "Network activity"),
                 "url": ("http://c2.example/gate", "url", "Network activity"),
                 "email": ("ops@c2.example", "email-src", "Payload delivery"),
                 "sha256": ("a" * 64, "sha256", "Payload delivery"),
                 "md5": ("b" * 32, "md5", "Payload delivery")}
        for ioc_type, (value, misp_type, category) in cases.items():
            with self.subTest(ioc_type=ioc_type):
                attr = attribute(envelope(ioc_type, value), "ev")
                self.assertEqual((attr["type"], attr["category"]), (misp_type, category))

    def test_value_is_the_canonical_one(self):
        attr = attribute(envelope("url", "HTTP://C2.Example/Gate.PHP/"), "ev")
        self.assertEqual(attr["value"], "http://c2.example/Gate.PHP")

    def test_first_seen_from_the_record_else_the_collection_time(self):
        dated = attribute(envelope("ipv4", "198.51.100.7", first_seen="2026-09-20T10:00:00Z"), "ev")
        self.assertEqual(dated["first_seen"], "2026-09-20T10:00:00+00:00")
        rfc822 = attribute(envelope("ipv4", "198.51.100.7",
                                    first_seen="Mon, 21 Sep 2026 06:00:00 GMT"), "ev")
        self.assertEqual(rfc822["first_seen"], "2026-09-21T06:00:00+00:00")

    def test_threat_names_become_tags(self):
        attr = attribute(envelope("ipv4", "198.51.100.7", threat_actor="LAB-APT-01",
                                  malware="LAB-MALWARE-Xeno", campaign=""), "ev")
        self.assertEqual(attr["Tag"], [{"name": "LAB-APT-01"}, {"name": "LAB-MALWARE-Xeno"}])
        self.assertNotIn("Tag", attribute(envelope("ipv4", "198.51.100.7"), "ev"))

    def test_uuids_are_deterministic(self):
        doc = envelope("domain", "c2.example")
        self.assertEqual(attribute(doc, "ev-1")["uuid"], attribute(doc, "ev-1")["uuid"])
        # MISP attribute UUIDs are global: the same IOC in another event needs its own
        self.assertNotEqual(attribute(doc, "ev-1")["uuid"], attribute(doc, "ev-2")["uuid"])
        self.assertEqual(event_uuid("s", "2026-09-21"), event_uuid("s", "2026-09-21"))
        self.assertNotEqual(event_uuid("s", "2026-09-21"), event_uuid("s", "2026-09-22"))

    def test_event_is_org_only_unpublished_and_tagged(self):
        ev = event("u", "lab-rss-mock", "2026-09-21")["Event"]
        self.assertEqual((ev["distribution"], ev["published"]), ("0", False))
        self.assertEqual({t["name"] for t in ev["Tag"]},
                         {"tlp:amber", 'osint-lab:source="lab-rss-mock"'})


# --------------------------------------------------------------- MISP answers

DUPLICATE = {"value": ["A similar attribute already exists for this event."],
             "uuid": ["The UUID provided is not unique"]}
EXISTS = "Event already exists, if you would like to edit it, use the url in the location header."


class MispAnswers(unittest.TestCase):
    """Canned from MISP 2.5.45 (the lab image), captured on 2026-09-21."""

    def answer(self, status, payload):
        resp = mock.Mock(status_code=status)
        resp.json.return_value = payload
        misp = Misp("https://misp.test", "key")
        patch = mock.patch.object(misp.session, "post", return_value=resp)
        patch.start()
        self.addCleanup(patch.stop)
        return misp

    ATTRS = [{"type": "ip-dst", "value": "198.51.100.7", "uuid": "a"},
             {"type": "domain", "value": "c2.example", "uuid": "b"}]

    def test_event_created_or_already_there(self):
        self.assertTrue(self.answer(200, {"Event": {"id": "3"}}).ensure_event({}))
        self.assertFalse(self.answer(404, {"message": EXISTS}).ensure_event({}))

    def test_event_refused_otherwise_is_retried_not_skipped(self):
        with self.assertRaises(PublishError):
            self.answer(403, {"message": "You do not have permission to do that."}).ensure_event({})

    def test_all_new(self):
        misp = self.answer(200, {"Attribute": [{}, {}]})
        self.assertEqual(misp.add_attributes("ev", self.ATTRS), (2, 0, []))

    def test_one_duplicate_one_new(self):
        misp = self.answer(200, {"Attribute": {}, "errors": {"attribute_0": DUPLICATE}})
        self.assertEqual(misp.add_attributes("ev", self.ATTRS), (1, 1, []))

    def test_all_duplicates(self):
        misp = self.answer(403, {"saved": False, "errors": {"attribute_0": DUPLICATE,
                                                            "attribute_1": DUPLICATE}})
        self.assertEqual(misp.add_attributes("ev", self.ATTRS), (0, 2, []))

    def test_single_duplicate_reports_flat(self):
        misp = self.answer(403, {"saved": False, "errors": DUPLICATE})
        self.assertEqual(misp.add_attributes("ev", self.ATTRS[:1]), (0, 1, []))

    def test_invalid_value_is_rejected_and_reported(self):
        misp = self.answer(200, {"Attribute": {}, "errors": {
            "attribute_0": {"value": ["IP address has an invalid format."]}}})
        added, duplicates, rejected = misp.add_attributes("ev", self.ATTRS)
        self.assertEqual((added, duplicates), (1, 0))
        self.assertEqual(rejected[0]["value"], "198.51.100.7")

    def test_whole_request_refused_is_retried(self):
        for status, payload in ((404, {"message": "Invalid event"}),
                                (403, {"message": "You do not have permission to do that."}),
                                (500, {"message": "Internal error"})):
            with self.subTest(status=status), self.assertRaises(PublishError):
                self.answer(status, payload).add_attributes("ev", self.ATTRS)

    def test_misp_unreachable(self):
        misp = Misp("https://misp.test", "key")
        with mock.patch.object(misp.session, "post", side_effect=requests.ConnectionError("down")), \
                self.assertRaises(PublishError):
            misp.ensure_event({})


# ------------------------------------------------------------------ passes

class Publishing(unittest.TestCase):

    def test_one_misp_event_per_source_and_day(self):
        s, misp = store(envelope("ipv4", "198.51.100.1", at=NOW - timedelta(minutes=9)),
                        envelope("ipv4", "198.51.100.2", at=NOW - timedelta(minutes=8)),
                        envelope("ipv4", "198.51.100.3", day="2026-09-20",
                                 at=NOW - timedelta(minutes=7)),
                        envelope("ipv4", "198.51.100.4", source="lab-feed-alpha",
                                 at=NOW - timedelta(minutes=6))), FakeMisp()
        summary = publish_once(s, misp, now=NOW)
        self.assertEqual(sorted(e["info"] for e in misp.events.values()),
                         ["OSINT feed: lab-feed-alpha 2026-09-21",
                          "OSINT feed: lab-rss-mock 2026-09-20",
                          "OSINT feed: lab-rss-mock 2026-09-21"])
        self.assertEqual((summary["added"], summary["events_created"]), (4, 3))

    def test_a_second_pass_sends_nothing_again(self):
        s, misp = store(envelope("ipv4", "198.51.100.1", at=NOW - timedelta(minutes=5))), FakeMisp()
        publish_once(s, misp, now=NOW)
        summary = publish_once(s, misp, now=NOW + timedelta(minutes=5))
        self.assertEqual((summary["pending"], summary["added"]), (0, 0))

    def test_failure_keeps_the_watermark_and_the_retry_is_harmless(self):
        docs = [envelope("ipv4", "198.51.100.1", at=NOW - timedelta(minutes=9)),
                envelope("ipv4", "198.51.100.2", source="lab-feed-alpha",
                         at=NOW - timedelta(minutes=8))]
        s = store(*docs)
        # groups go in (source, day) order: lab-feed-alpha first, then lab-rss-mock
        misp = FakeMisp(fail_on_event=event_uuid("lab-rss-mock", "2026-09-21"))
        with self.assertRaises(PublishError):
            publish_once(s, misp, now=NOW)
        self.assertIsNone(s.state.find_one({"_id": "misp"}))
        summary = publish_once(s, misp, now=NOW)
        self.assertEqual((summary["added"], summary["duplicates"]), (1, 1))

    def test_first_run_only_goes_back_the_backfill_window(self):
        s, misp = store(envelope("ipv4", "198.51.100.1", at=NOW - timedelta(hours=3)),
                        envelope("ipv4", "198.51.100.2", at=NOW - timedelta(minutes=30))), FakeMisp()
        summary = publish_once(s, misp, backfill_hours=1, now=NOW)
        self.assertEqual(summary["added"], 1)

    def test_start_point_is_kept_when_nothing_is_pending(self):
        # otherwise the backfill window slides forward and skips what came in between
        s, misp = store(), FakeMisp()
        publish_once(s, misp, backfill_hours=1, now=NOW)
        late = envelope("ipv4", "198.51.100.9", at=NOW + timedelta(minutes=10))
        s.events.docs[late["_id"]] = late
        summary = publish_once(s, misp, backfill_hours=1, now=NOW + timedelta(hours=3))
        self.assertEqual(summary["added"], 1)

    def test_content_events_are_not_published(self):
        page = envelope("ipv4", "198.51.100.1", data_type="RSS_ITEM", at=NOW - timedelta(minutes=5))
        summary = publish_once(store(page), FakeMisp(), now=NOW)
        self.assertEqual(summary["pending"], 0)


if __name__ == "__main__":
    unittest.main()
