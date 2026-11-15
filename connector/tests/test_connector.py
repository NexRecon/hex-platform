"""Connector tests — no OpenCTI, no RabbitMQ needed.

    cd connector && python tests/test_connector.py
"""

from __future__ import annotations

import json
import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import stix2  # noqa: E402

from app.stix_mapper import StixMapper, build_pattern  # noqa: E402

LEAK_EVENT = {
    "id": "7e246d93-f024-4dcc-b1a8-6e99e054f6cc",
    "schema_version": "1.0",
    "source": "leakradar",
    "event_type": "credential_leak",
    "title": "Credential leak: ceo@corp.example.com",
    "description": "Credentials exposed in 'Collection #1'.",
    "url": "http://leak.example/dump",
    "observables": [
        {"type": "email", "value": "ceo@corp.example.com", "description": "leaked credential", "valid": True},
        {"type": "domain", "value": "vpn.corp.example.com", "description": "affected domain", "valid": True},
        {"type": "username", "value": "jdoe", "description": "", "valid": True},
        {"type": "ipv4", "value": "203.0.113.10", "description": "", "valid": True},
        {"type": "sha256", "value": "a" * 64, "description": "", "valid": True},
        {"type": "cve", "value": "CVE-2024-3400", "description": "", "valid": True},
        {"type": "btc_address", "value": "1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa", "description": "", "valid": True},
    ],
    "tags": ["credential-leak", "asset-match", "risk:critical"],
    "severity": "high",
    "confidence": 90,
    "observed_at": "2026-01-15T00:00:00+00:00",
    "risk": {
        "score": 100,
        "level": "critical",
        "matched_assets": ["corp.example.com"],
        "reasons": ["severity 'high' = 70", "monitored domain 'corp.example.com' appears in the event"],
    },
    "raw_ref": "s3://raw-data/leakradar/2026/01/15/x.json",
    "validation_errors": [],
}


def objects_of(bundle_json: str, stix_type: str) -> list[dict]:
    return [o for o in json.loads(bundle_json)["objects"] if o["type"] == stix_type]


class TestPatterns(unittest.TestCase):
    def test_each_type_has_a_pattern(self):
        cases = {
            "ipv4": "[ipv4-addr:value = '1.2.3.4']",
            "domain": "[domain-name:value = 'x.example']",
            "onion": "[domain-name:value = 'x.example']",
            "url": "[url:value = 'x.example']",
            "email": "[email-addr:value = 'x.example']",
            "md5": "[file:hashes.'MD5' = 'x.example']",
            "sha1": "[file:hashes.'SHA-1' = 'x.example']",
            "sha256": "[file:hashes.'SHA-256' = 'x.example']",
            "username": "[user-account:account_login = 'x.example']",
            "btc_address": "[cryptocurrency-wallet:value = 'x.example']",
        }
        self.assertEqual(build_pattern("ipv4", "1.2.3.4"), cases["ipv4"])
        for type_, expected in cases.items():
            if type_ == "ipv4":
                continue
            self.assertEqual(build_pattern(type_, "x.example"), expected, type_)

    def test_quote_is_escaped(self):
        """A value containing a quote must not break out of the pattern."""
        pattern = build_pattern("username", "o'brien")
        self.assertIn("\\'", pattern)
        self.assertEqual(pattern, "[user-account:account_login = 'o\\'brien']")

    def test_unknown_type_has_no_pattern(self):
        self.assertIsNone(build_pattern("mystery", "x"))


class TestBundleShape(unittest.TestCase):
    def setUp(self):
        self.bundle = StixMapper(tlp="amber").build_bundle(LEAK_EVENT)

    def test_bundle_is_valid_stix(self):
        """The real STIX library must accept it — this is what OpenCTI parses."""
        parsed = stix2.parse(self.bundle, allow_custom=True)
        self.assertEqual(parsed.type, "bundle")
        self.assertGreater(len(parsed.objects), 10)

    def test_observables_created(self):
        for stix_type in ("email-addr", "domain-name", "user-account", "ipv4-addr", "file"):
            self.assertEqual(len(objects_of(self.bundle, stix_type)), 1, stix_type)

    def test_cve_becomes_vulnerability_not_indicator(self):
        vulns = objects_of(self.bundle, "vulnerability")
        self.assertEqual(len(vulns), 1)
        self.assertEqual(vulns[0]["name"], "CVE-2024-3400")
        patterns = [i["pattern"] for i in objects_of(self.bundle, "indicator")]
        self.assertFalse(any("CVE" in p for p in patterns))

    def test_indicator_per_observable_with_relationship(self):
        indicators = objects_of(self.bundle, "indicator")
        relationships = objects_of(self.bundle, "relationship")
        self.assertEqual(len(indicators), 6)  # 7 observables minus the CVE
        self.assertEqual(len(relationships), 6)
        self.assertTrue(all(r["relationship_type"] == "based-on" for r in relationships))

    def test_report_references_everything(self):
        report = objects_of(self.bundle, "report")[0]
        # every object except the author, the marking and the report itself
        self.assertEqual(len(report["object_refs"]), 19)
        self.assertEqual(report["report_types"], ["credential_leak"])

    def test_risk_becomes_opencti_score(self):
        report = objects_of(self.bundle, "report")[0]
        self.assertEqual(report["x_opencti_score"], 100)
        for indicator in objects_of(self.bundle, "indicator"):
            self.assertEqual(indicator["x_opencti_score"], 100)

    def test_reasons_land_in_description(self):
        report = objects_of(self.bundle, "report")[0]
        self.assertIn("Why this score", report["description"])
        self.assertIn("corp.example.com", report["description"])

    def test_external_references(self):
        report = objects_of(self.bundle, "report")[0]
        sources = {ref["source_name"] for ref in report["external_references"]}
        self.assertEqual(sources, {"leakradar", "raw-payload", "pipeline-event-id", "protected-evidence-review"})
        evidence = next(ref for ref in report["external_references"] if ref["source_name"] == "protected-evidence-review")
        self.assertEqual(evidence["url"], "http://127.0.0.1:8090/?event=" + LEAK_EVENT["id"])

    def test_tlp_marking_applied(self):
        markings = objects_of(self.bundle, "marking-definition")
        self.assertEqual(len(markings), 1)
        self.assertEqual(markings[0]["definition"]["tlp"], "amber")

    def test_author_identity(self):
        identities = objects_of(self.bundle, "identity")
        self.assertEqual(len(identities), 1)
        self.assertIn("leakradar", identities[0]["name"])
        self.assertEqual(identities[0]["identity_class"], "organization")


class TestDeterminism(unittest.TestCase):
    def test_same_event_same_ids(self):
        """Re-sending an event must update entities in OpenCTI, not duplicate them."""
        first = json.loads(StixMapper().build_bundle(LEAK_EVENT))
        second = json.loads(StixMapper().build_bundle(LEAK_EVENT))
        ids_first = sorted(o["id"] for o in first["objects"])
        ids_second = sorted(o["id"] for o in second["objects"])
        self.assertEqual(ids_first, ids_second)

    def test_different_value_different_indicator_id(self):
        other = json.loads(json.dumps(LEAK_EVENT))
        other["observables"] = [{"type": "ipv4", "value": "198.51.100.7", "description": "", "valid": True}]
        base = json.loads(json.dumps(LEAK_EVENT))
        base["observables"] = [{"type": "ipv4", "value": "203.0.113.10", "description": "", "valid": True}]
        id_a = objects_of(StixMapper().build_bundle(base), "indicator")[0]["id"]
        id_b = objects_of(StixMapper().build_bundle(other), "indicator")[0]["id"]
        self.assertNotEqual(id_a, id_b)


class TestEdgeCases(unittest.TestCase):
    def test_event_with_no_observables_still_valid(self):
        """A ransomware post with no technical indicator must not produce an
        invalid report (object_refs is a required, non-empty STIX property)."""
        event = {
            "id": "x", "source": "ransomwatch", "event_type": "ransomware_post",
            "title": "LockBit claims Acme Corp", "description": "",
            "observables": [], "tags": ["ransomware"], "confidence": 75,
            "observed_at": "2026-02-03T09:12:00+00:00",
            "risk": {"score": 90, "level": "critical", "matched_assets": [], "reasons": []},
        }
        bundle = StixMapper().build_bundle(event)
        stix2.parse(bundle, allow_custom=True)
        report = objects_of(bundle, "report")[0]
        self.assertEqual(len(report["object_refs"]), 1)

    def test_unknown_observable_type_is_skipped(self):
        event = json.loads(json.dumps(LEAK_EVENT))
        event["observables"] = [{"type": "alien_type", "value": "???", "description": "", "valid": True}]
        bundle = StixMapper().build_bundle(event)
        stix2.parse(bundle, allow_custom=True)
        self.assertEqual(objects_of(bundle, "indicator"), [])

    def test_indicators_can_be_disabled(self):
        bundle = StixMapper(create_indicators=False).build_bundle(LEAK_EVENT)
        self.assertEqual(objects_of(bundle, "indicator"), [])
        self.assertEqual(objects_of(bundle, "relationship"), [])
        self.assertEqual(len(objects_of(bundle, "ipv4-addr")), 1)  # observables remain

    def test_tlp_levels(self):
        for level, expected in (("clear", "white"), ("green", "green"), ("red", "red")):
            bundle = StixMapper(tlp=level).build_bundle(LEAK_EVENT)
            marking = objects_of(bundle, "marking-definition")[0]
            self.assertEqual(marking["definition"]["tlp"], expected)

    def test_bad_timestamp_does_not_crash(self):
        event = json.loads(json.dumps(LEAK_EVENT))
        event["observed_at"] = "not a date"
        stix2.parse(StixMapper().build_bundle(event), allow_custom=True)


class TestForwarder(unittest.TestCase):
    """The decision logic around sending, with a fake pycti helper."""

    def setUp(self):
        from app.config import ConnectorConfig
        from app.main import EventForwarder

        class FakeWork:
            def __init__(self):
                self.initiated = []
                self.processed = []

            def initiate_work(self, connector_id, name):
                self.initiated.append(name)
                return f"work-{len(self.initiated)}"

            def to_processed(self, work_id, message):
                self.processed.append(work_id)

        class FakeApi:
            def __init__(self):
                self.work = FakeWork()

        class FakeHelper:
            connect_id = "fake-connector-id"

            def __init__(self):
                self.api = FakeApi()
                self.bundles = []

            def send_stix2_bundle(self, bundle, **kwargs):
                self.bundles.append((bundle, kwargs))
                return []

        self.helper = FakeHelper()
        self.config = ConnectorConfig()
        self.forwarder = EventForwarder(self.config, self.helper)

    def test_event_is_sent(self):
        self.assertTrue(self.forwarder.handle(json.loads(json.dumps(LEAK_EVENT))))
        self.assertEqual(len(self.helper.bundles), 1)
        self.assertEqual(self.forwarder.stats["sent"], 1)

    def test_work_tracked(self):
        self.forwarder.handle(json.loads(json.dumps(LEAK_EVENT)))
        self.assertEqual(len(self.helper.api.work.initiated), 1)
        self.assertEqual(len(self.helper.api.work.processed), 1)

    def test_low_risk_skipped(self):
        from app.config import ConnectorConfig
        from app.main import EventForwarder

        config = ConnectorConfig()
        object.__setattr__(config, "min_risk", 50)
        forwarder = EventForwarder(config, self.helper)

        low = json.loads(json.dumps(LEAK_EVENT))
        low["risk"]["score"] = 20
        self.assertTrue(forwarder.handle(low))
        self.assertEqual(len(self.helper.bundles), 0)
        self.assertEqual(forwarder.stats["skipped_low_risk"], 1)

    def test_opencti_failure_raises_for_redelivery(self):
        class FailingHelper(type(self.helper)):
            def send_stix2_bundle(self, bundle, **kwargs):
                raise ConnectionError("opencti is down")

        from app.main import EventForwarder

        forwarder = EventForwarder(self.config, FailingHelper())
        with self.assertRaises(ConnectionError):
            forwarder.handle(json.loads(json.dumps(LEAK_EVENT)))
        self.assertEqual(forwarder.stats["failed"], 1)


class TestQueueTopology(unittest.TestCase):
    """RabbitMQ discards anything published to an exchange with no bound queue.
    A dead-letter route that is declared but never bound therefore loses exactly
    the messages it exists to preserve."""

    def setUp(self):
        from app.config import RabbitConfig
        from app.consumer import Consumer

        class RecordingChannel:
            def __init__(self):
                self.exchanges = []
                self.queues = []
                self.bindings = []

            def exchange_declare(self, exchange, **kwargs):
                self.exchanges.append(exchange)

            def queue_declare(self, queue, **kwargs):
                self.queues.append(queue)

            def queue_bind(self, queue, exchange, routing_key, **kwargs):
                self.bindings.append((queue, exchange, routing_key))

            def basic_qos(self, **kwargs):
                pass

        self.config = RabbitConfig()
        self.channel = RecordingChannel()
        self.consumer = Consumer(self.config, lambda event: True)
        self.consumer.channel = self.channel
        self.consumer._declare()

    def test_input_queue_is_bound(self):
        self.assertIn(self.config.queue, self.channel.queues)
        self.assertIn(
            (self.config.queue, self.config.exchange, self.config.routing_key),
            self.channel.bindings,
        )

    def test_dead_letter_queue_is_declared_and_bound(self):
        self.assertIn(self.config.dlq_queue, self.channel.queues)
        self.assertIn(
            (self.config.dlq_queue, self.config.dlq_exchange, self.config.dlq_routing_key),
            self.channel.bindings,
            "dead-lettered events would be discarded by RabbitMQ",
        )

    def test_input_queue_routes_failures_to_the_dead_letter_exchange(self):
        self.assertIn(self.config.dlq_exchange, self.channel.exchanges)


if __name__ == "__main__":
    unittest.main(verbosity=2)
