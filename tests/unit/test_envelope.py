"""Deterministic ids, dedup keys and validation (ingestion/envelope.py)."""
import unittest

from ingestion.envelope import ValidationError, build, dedup_key, event_id, validate


class EventId(unittest.TestCase):

    def test_namespace_never_changes(self):
        # a new NS_INGEST would re-id every stored event, so one known id is pinned
        self.assertEqual(event_id("IOC|ipv4|203.0.113.209"),
                         "ab6a24e6-0125-50c8-8ead-950a88a7beca")

    def test_one_indicator_from_two_sources_is_one_event(self):
        a = dedup_key("IOC", {"ioc_type": "url", "value": "HTTP://C2.Example/Gate.PHP/"}, "feed-a")
        b = dedup_key("IOC", {"ioc_type": "url", "value": "http://c2.example/Gate.PHP"}, "feed-b")
        self.assertEqual(a, b)


class ItemKeys(unittest.TestCase):

    def test_item_ids_are_used_when_present(self):
        self.assertEqual(dedup_key("RSS_ITEM", {"guid": "g-1", "title": "x"}, "rss:h"),
                         "RSS_ITEM|rss:h|g-1")
        self.assertEqual(dedup_key("TELEGRAM_MESSAGE", {"id": "-100:42"}, "telegram:c"),
                         "TELEGRAM_MESSAGE|telegram:c|-100:42")

    def test_items_without_any_id_stay_distinct(self):
        # RSS 2.0 makes guid and link optional; such items used to share one key
        a = dedup_key("RSS_ITEM", {"guid": "", "link": "", "title": "first post"}, "rss:h")
        b = dedup_key("RSS_ITEM", {"guid": "", "link": "", "title": "second post"}, "rss:h")
        self.assertNotEqual(event_id(a), event_id(b))


class Validate(unittest.TestCase):

    @staticmethod
    def envelope(data_type, raw):
        return build(raw, collector="unit", source="unit", data_type=data_type,
                     batch_id="unit-batch", raw_object="minio://raw-data/unit")

    def test_every_collector_data_type_is_accepted(self):
        for data_type in ("RSS_ITEM", "ONION_CONTENT", "PASTE_ITEM", "TELEGRAM_MESSAGE"):
            with self.subTest(data_type=data_type):
                self.assertTrue(validate(self.envelope(data_type, {"id": "x", "content": "y"})))

    def test_malformed_ioc_is_refused(self):
        for raw in ({"ioc_type": "ipv4"}, {"ioc_type": "hostname", "value": "x"}):
            with self.subTest(raw=raw), self.assertRaises(ValidationError):
                validate(self.envelope("IOC", raw))


if __name__ == "__main__":
    unittest.main()
