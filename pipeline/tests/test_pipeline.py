"""Unit tests — no RabbitMQ, MongoDB or MinIO required.

Run from the pipeline/ directory:  python -m pytest tests -v
(or without pytest:                python tests/test_pipeline.py)
"""

from __future__ import annotations

import importlib.util
import os
import sys
import json as json_module
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from app.dedup import Deduplicator, compute_hash  # noqa: E402
from app.enrichment import enrich  # noqa: E402
from app.normalizer import normalize, parse_timestamp  # noqa: E402
from app.risk_engine import RiskEngine  # noqa: E402
from app.schema import CanonicalEvent  # noqa: E402
from app.validator import (  # noqa: E402
    RawMessageError,
    is_domain,
    is_email,
    is_ipv4,
    is_publishable,
    validate_event,
    validate_raw,
)

ASSETS = {
    "domains": ["acmecorp.com"],
    "ips": ["45.33.32.156"],
    "emails": ["ceo@acmecorp.com"],
    "brands": ["acme corp"],
    "keywords": ["acme internal"],
    "cves": ["CVE-2024-3400"],
}


def leak(url="", username="", **overrides):
    """Build a LeakRadar record in the shape the API really returns.

    Defined once, here, because the earlier version of these tests invented
    fields ('email', 'breach', 'leak_date') that no LeakRadar endpoint has
    ever returned -- so the suite passed while asserting against a shape that
    did not exist. The fields below are the ones in the OpenAPI spec:

        id · url · username · username_masked · password · password_strength
        unlocked · is_email · added_at · status · category

    Note there is no 'email' field: `username` holds the address, and
    `is_email` says whether it is one.
    """
    record = {
        "source": "leakradar",
        "id": "lr-test-1",
        "url": url,
        "username": username,
        "is_email": "@" in username,
        "unlocked": False,
        "category": "employees",
    }
    record.update(overrides)
    return record


def raw_file_hit(value="45.33.32.156", entry_path="", seq=4, **overrides):
    """A raw_files item in the shape the live API really returns.

    Captured from run 204997 on the real account with tools/inspect_run.py --
    every notification run there is dataset='raw_files', which the credential
    mapping cannot read at all. Note what is NOT here: no url, no username, no
    indicator of any kind. `notification_value` is the only thing that ties the
    hit to one of our assets, and the COLLECTOR puts it there by resolving
    notification_id against /notifications -- the API does not.
    """
    path = entry_path or (
        "f3285f9c__150a7b21.bin/RU_ISlM5_22.09.2026_23-08-31/All Passwords.txt"
    )
    record = {
        "source": "leakradar",
        "dataset": "raw_files",
        "id": f"215414:{path}:{seq}",
        "item_type": "raw",
        "container_id": 215414,
        "entry_path": path,
        "seq": seq,
        "ingested_at": "2026-09-27T04:23:51.822Z",
        "notification_run_id": "204997",
        "notification_id": 14919,
        "notification_value": value,
    }
    record.update(overrides)
    return record


class TestValidator(unittest.TestCase):
    def test_ip(self):
        self.assertTrue(is_ipv4("8.8.8.8"))
        self.assertFalse(is_ipv4("999.1.1.1"))
        self.assertFalse(is_ipv4("not-an-ip"))

    def test_domain(self):
        self.assertTrue(is_domain("secure-bank.co.uk"))
        self.assertFalse(is_domain("example.com"))  # noise list
        self.assertFalse(is_domain("no-dot"))

    def test_email(self):
        self.assertTrue(is_email("user@company.org"))
        self.assertFalse(is_email("user@@company.org"))

    def test_raw_requires_source(self):
        with self.assertRaises(RawMessageError):
            validate_raw({"title": "no source"})
        with self.assertRaises(RawMessageError):
            validate_raw("a string")
        self.assertEqual(validate_raw({"source": "x"})["source"], "x")

    def test_invalid_observables_dropped(self):
        event = CanonicalEvent(source="test", event_type="other")
        event.add_observable("ipv4", "8.8.8.8")
        event.add_observable("ipv4", "300.300.300.300")
        event.add_observable("sha256", "not-a-hash")
        validate_event(event)
        self.assertEqual([o.value for o in event.observables], ["8.8.8.8"])
        self.assertEqual(len(event.validation_errors), 2)

    def test_unknown_event_type_falls_back(self):
        event = CanonicalEvent(source="test", event_type="made_up", severity="apocalyptic")
        validate_event(event)
        self.assertEqual(event.event_type, "other")
        self.assertEqual(event.severity, "medium")


class TestNormalizer(unittest.TestCase):
    def test_leakradar(self):
        event = normalize(
            leak(
                url="https://corp.acmecorp.com/login",
                username="ceo@acmecorp.com",
                password="hunter2",
                password_strength=0,
                unlocked=True,
                added_at="2026-01-15",
            )
        )
        self.assertEqual(event.event_type, "credential_leak")
        self.assertIn("ceo@acmecorp.com", event.values_of("email"))
        # The host comes from the url -- the site the credential opens.
        self.assertIn("corp.acmecorp.com", event.values_of("domain"))
        self.assertTrue(event.observed_at.startswith("2026-01-15"))
        self.assertTrue(event.meta["has_password"])
        self.assertEqual(event.meta["password_strength"], 0)

    def test_leakradar_never_carries_the_password(self):
        """The whole record is in `raw`; the event must only carry the flag."""
        event = normalize(leak(url="https://acmecorp.com", username="ceo@acmecorp.com",
                               password="hunter2", unlocked=True))
        self.assertNotIn("hunter2", str(event.to_dict()))
        self.assertTrue(event.meta["has_password"])

    def test_leakradar_unknown_shape_is_dead_lettered_not_dropped(self):
        """A record with neither url nor username means the API changed.

        It must raise -- an empty event would be filtered out silently and
        the leaks would just stop arriving with no error anywhere.
        """
        from app.normalizers.leakradar import LeakRadarShapeError

        with self.assertRaises(LeakRadarShapeError):
            normalize({"source": "leakradar", "id": "lr-9", "category": "employees"})

    def test_unknown_source_uses_generic(self):
        event = normalize({"source": "brand-new-feed", "content": "contact 8.8.8.8 and CVE-2024-3400"})
        self.assertEqual(event.source, "brand-new-feed")
        self.assertIn("unmapped-source", event.tags)
        self.assertIn("8.8.8.8", event.values_of("ipv4"))
        self.assertIn("CVE-2024-3400", event.values_of("cve"))

    def test_text_extraction(self):
        event = normalize(
            {
                "source": "paste",
                "content": (
                    "dump from http://evil.test/x with admin@victim.org, "
                    "host 45.33.32.156, hash d41d8cd98f00b204e9800998ecf8427e, "
                    "mirror abcdefghij234567.onion"
                ),
            }
        )
        self.assertIn("admin@victim.org", event.values_of("email"))
        self.assertIn("45.33.32.156", event.values_of("ipv4"))
        self.assertIn("d41d8cd98f00b204e9800998ecf8427e", event.values_of("md5"))
        self.assertIn("abcdefghij234567.onion", event.values_of("onion"))

    def test_private_ip_ignored(self):
        event = normalize({"source": "paste", "content": "internal host 192.168.1.5 only"})
        self.assertEqual(event.values_of("ipv4"), [])

    def test_timestamp_formats(self):
        for value in ("2026-01-15", "2026-01-15 10:00:00", "2026-01-15T10:00:00Z", 1768478400):
            self.assertTrue(parse_timestamp(value).startswith("2026-01-1"))


class TestDedup(unittest.TestCase):
    def test_same_content_same_hash(self):
        a = normalize(leak(url="https://b.com/login", username="a@b.com"))
        b = normalize(leak(url="https://b.com/login", username="a@b.com"))
        self.assertEqual(compute_hash(a), compute_hash(b))

    def test_different_content_different_hash(self):
        a = normalize(leak(username="a@b.com"))
        b = normalize(leak(username="c@d.com"))
        self.assertNotEqual(compute_hash(a), compute_hash(b))

    def test_memory_fallback_detects_repeat(self):
        dedup = Deduplicator(storage=None)
        first = normalize(leak(username="a@b.com"))
        second = normalize(leak(username="a@b.com"))
        self.assertFalse(dedup.is_duplicate(first))
        self.assertTrue(dedup.is_duplicate(second))
        self.assertEqual(dedup.stats["duplicates"], 1)


class TestEnrichment(unittest.TestCase):
    def test_keyword_tags(self):
        event = normalize({"source": "paste", "title": "RedLine stealer logs", "content": "combolist inside"})
        enrich(event)
        self.assertIn("infostealer", event.tags)
        self.assertIn("credential-leak", event.tags)

    def test_suspicious_tld(self):
        event = normalize({"source": "paste", "content": "payload at hxxp mirror badsite.tk here"})
        validate_event(event)
        enrich(event)
        self.assertIn("suspicious-tld", event.tags)

    def test_counts_recorded(self):
        event = normalize({"source": "paste", "content": "8.8.8.8 and 1.1.1.1"})
        validate_event(event)
        enrich(event)
        self.assertEqual(event.meta["observable_counts"].get("ipv4"), 2)


class TestRiskEngine(unittest.TestCase):
    def setUp(self):
        self.engine = RiskEngine(ASSETS)

    def test_asset_match_raises_risk(self):
        event = normalize(
            leak(url="https://vpn.acmecorp.com/", username="ceo@acmecorp.com", severity="high")
        )
        validate_event(event)
        enrich(event)
        self.engine.score(event)
        self.assertIn("acmecorp.com", event.risk.matched_assets)
        self.assertIn(event.risk.level, ("high", "critical"))
        self.assertIn("asset-match", event.tags)

    def test_unrelated_event_scores_lower(self):
        related = normalize(leak(username="ceo@acmecorp.com", severity="medium"))
        unrelated = normalize(leak(username="someone@other-company.org", severity="medium"))
        for event in (related, unrelated):
            validate_event(event)
            enrich(event)
            self.engine.score(event)
        self.assertGreater(related.risk.score, unrelated.risk.score)

    def test_subdomain_matching(self):
        event = normalize({"source": "paste", "content": "leak affecting mail.corp.acmecorp.com"})
        validate_event(event)
        enrich(event)
        self.engine.score(event)
        self.assertIn("acmecorp.com", event.risk.matched_assets)

    def test_cve_watchlist(self):
        event = normalize({"source": "paste", "content": "exploit for CVE-2024-3400 for sale"})
        validate_event(event)
        enrich(event)
        self.engine.score(event)
        self.assertIn("CVE-2024-3400", event.risk.matched_assets)

    def test_the_scale_actually_separates_cases(self):
        """The calibration guard.

        The previous scoring put every one of these in 'critical', which is the
        same as having no scale at all: with five hundred customer records in
        the queue, nothing pointed at the employee VPN credential. These five
        cases are ordered by how much they should cost an analyst's attention,
        and the test asserts that ordering rather than exact numbers, so the
        constants can be retuned without rewriting the test -- but they cannot
        be retuned into a flat scale again.
        """
        engine = RiskEngine({"domains": ["acmecorp.com"]})

        def score(**extra):
            event = normalize(leak(
                url="https://vpn.acmecorp.com/login",
                username="jdoe@acmecorp.com", **extra))
            validate_event(event)
            enrich(event)
            engine.score(event)
            return event.risk

        ours_now = score(category="employees", unlocked=True,
                         password="x", password_strength=0)
        ours_later = score(category="employees", unlocked=False)
        supplier = score(category="third_parties", unlocked=True, password="x")
        customer = score(category="customers", unlocked=False)

        someone_else = normalize(leak(url="https://other-company.org/login",
                                      username="bob@other-company.org",
                                      category="customers"))
        validate_event(someone_else)
        enrich(someone_else)
        engine.score(someone_else)

        ladder = [ours_now, ours_later, supplier, customer, someone_else.risk]
        scores = [r.score for r in ladder]
        self.assertEqual(scores, sorted(scores, reverse=True),
                         f"the risk ladder is out of order: {scores}")
        self.assertGreater(len(set(scores)), 3,
                           f"the scale has collapsed - too many ties: {scores}")

        # The two ends must land in different bands, or triage is impossible.
        self.assertEqual(ours_now.level, "critical")
        self.assertIn(someone_else.risk.level, ("info", "low"))
        self.assertNotEqual(customer.level, "critical",
                            "a locked customer record is not a drop-everything event")

    def test_score_bounds(self):
        event = normalize({"source": "ransomwatch", "group_name": "LockBit", "victim": "Acme Corp"})
        validate_event(event)
        enrich(event)
        self.engine.score(event)
        self.assertGreaterEqual(event.risk.score, 0)
        self.assertLessEqual(event.risk.score, 100)


class TestFileNamesAreNotDomains(unittest.TestCase):
    """A paste is full of file names, and 'report.pdf' has the same shape as
    'evil.com'. Without a guard, every one of them reaches OpenCTI as a domain."""

    def test_common_extensions_rejected(self):
        for name in ("report.pdf", "dump.sql", "creds.txt", "payload.exe", "backup.tar.gz",
                     "config.yml", "shell.php", "notes.md", "db.sqlite", "key.pem"):
            self.assertFalse(is_domain(name), f"{name} was accepted as a domain")

    def test_real_domains_still_accepted(self):
        for host in ("evil-site.ru", "mail.company.org", "cdn.assets.net", "a.co"):
            self.assertTrue(is_domain(host), f"{host} was rejected")

    def test_zip_and_mov_stay_domains(self):
        """Both are real TLDs, so they are judged as suspicious, not discarded."""
        self.assertTrue(is_domain("download.zip"))
        self.assertTrue(is_domain("watch.mov"))

    def test_extraction_skips_file_names(self):
        event = normalize({
            "source": "paste",
            "content": "attached report.pdf and creds.txt, contact at evil-site.ru",
        })
        validate_event(event)
        domains = event.values_of("domain")
        self.assertIn("evil-site.ru", domains)
        self.assertNotIn("report.pdf", domains)
        self.assertNotIn("creds.txt", domains)


class TestPublishFailureIsNotSilent(unittest.TestCase):
    """If the event cannot reach the connector, acking it would lose it. And a
    plain retry would be swallowed by dedup as a duplicate of the failed
    attempt — so the dedup mark has to be rolled back too."""

    def setUp(self):
        from app.config import PipelineConfig
        from app.main import EventProcessor

        class FakeStorage:
            mongo_available = False
            minio_available = False

            def save_event(self, event_dict):
                return True

            def save_raw(self, *_args):
                return ""

            def health(self):
                return {"mongo": False, "minio": False}

        class FailingProducer:
            def __init__(self):
                self.dead = []

            def publish_event(self, event_dict):
                return False  # the channel is gone

            def publish_dead_letter(self, body, reason):
                self.dead.append(reason)
                return True

        config = PipelineConfig()
        object.__setattr__(config, "assets_file", "/nonexistent")
        object.__setattr__(config, "store_raw", False)
        self.processor = EventProcessor(config, FakeStorage(), FailingProducer())

    def test_raises_so_the_message_is_redelivered(self):
        from app.main import PublishFailed

        with self.assertRaises(PublishFailed):
            self.processor.process(leak(username="a@corp.example.com"), "{}")
        self.assertEqual(self.processor.stats["failed_publish"], 1)

    def test_dedup_mark_is_rolled_back(self):
        from app.main import PublishFailed

        message = leak(username="a@corp.example.com")
        with self.assertRaises(PublishFailed):
            self.processor.process(dict(message), "{}")
        # The redelivery must be judged fresh, not as a duplicate of the failure.
        with self.assertRaises(PublishFailed):
            self.processor.process(dict(message), "{}")
        self.assertEqual(self.processor.stats["duplicates"], 0, "the retry was swallowed as a duplicate")


@unittest.skipIf(importlib.util.find_spec("pika") is None,
                 "pika is not installed - these are the only tests that need it")
class TestProducerReconnect(unittest.TestCase):
    """The producer shares the consumer's channel. When RabbitMQ drops and the
    consumer builds a new channel, the producer must publish on the NEW one —
    a cached reference would be dead for the rest of the process's life.

    Skipped rather than failed when pika is missing: every other test in this
    file runs on a bare Python install on purpose, and a hard ModuleNotFoundError
    here makes verify_platform.ps1 report a broken platform when the truth is
    only that an optional dependency is absent.
    """

    def setUp(self):
        from app.config import RabbitConfig
        from app.producer import Producer

        class FakeChannel:
            def __init__(self, name):
                self.name = name
                self.closed = False
                self.published = []

            def exchange_declare(self, **kwargs):
                pass

            def queue_declare(self, **kwargs):
                pass

            def queue_bind(self, **kwargs):
                pass

            def basic_publish(self, **kwargs):
                if self.closed:
                    raise RuntimeError("channel is closed")
                self.published.append(kwargs)

        class FakeConsumer:
            def __init__(self):
                self.channel = FakeChannel("first")

            def reconnect(self):
                self.channel.closed = True
                self.channel = FakeChannel("second")

        self.FakeChannel = FakeChannel
        self.consumer = FakeConsumer()
        self.producer = Producer(RabbitConfig())
        self.producer.attach_provider(lambda: self.consumer.channel)

    def test_publishes_on_the_new_channel_after_reconnect(self):
        event = {"id": "1", "source": "test", "risk": {"level": "high", "score": 70}}
        self.assertTrue(self.producer.publish_event(event))
        first = self.consumer.channel

        self.consumer.reconnect()

        event["id"] = "2"
        self.assertTrue(self.producer.publish_event(event), "publish failed after reconnect")
        self.assertEqual(len(first.published), 1, "the old channel received a second message")
        self.assertEqual(len(self.consumer.channel.published), 1)
        self.assertEqual(self.producer.published, 2)

    def test_dead_letters_also_follow_the_new_channel(self):
        self.producer.publish_dead_letter("{}", "reason")
        self.consumer.reconnect()
        self.assertTrue(self.producer.publish_dead_letter("{}", "reason after reconnect"))
        self.assertEqual(self.producer.dead_lettered, 2)

    def test_fixed_channel_still_supported(self):
        """attach() keeps working for a producer that owns its own channel."""
        from app.config import RabbitConfig
        from app.producer import Producer

        channel = self.FakeChannel("fixed")
        producer = Producer(RabbitConfig())
        producer.attach(channel)
        producer.publish_event({"id": "1", "source": "test", "risk": {"level": "low", "score": 1}})
        self.assertEqual(len(channel.published), 1)


class TestLabMode(unittest.TestCase):
    """LAB_MODE must reproduce process.is_lab_safe from the existing seeder:
    only RFC 5737 ranges and .example / .test / .example.com are allowed in."""

    def setUp(self):
        from app.validator import set_lab_mode

        set_lab_mode(True)

    def tearDown(self):
        from app.validator import set_lab_mode

        set_lab_mode(False)

    def test_lab_ip_accepted_real_ip_rejected(self):
        event = normalize({"source": "paste", "content": "lab host 203.0.113.10 vs real 8.8.8.8"})
        validate_event(event)
        self.assertIn("203.0.113.10", event.values_of("ipv4"))
        self.assertNotIn("8.8.8.8", event.values_of("ipv4"))

    def test_lab_domain_accepted(self):
        event = normalize(leak(url="https://vpn.example/login", username="user@corp.example.com"))
        validate_event(event)
        self.assertIn("user@corp.example.com", event.values_of("email"))
        self.assertIn("vpn.example", event.values_of("domain"))

    def test_real_domain_rejected_with_reason(self):
        event = normalize(leak(url="https://acmecorp.com/login"))
        validate_event(event)
        self.assertEqual(event.values_of("domain"), [])
        self.assertTrue(any("not lab-safe" in e for e in event.validation_errors))

    def test_onion_rejected_in_lab_mode(self):
        event = normalize({"source": "ahmia", "url": "http://abcdefghij234567.onion/market"})
        validate_event(event)
        self.assertEqual(event.values_of("onion"), [])

    def test_hashes_and_cves_still_pass(self):
        event = normalize(
            {"source": "paste", "content": "d41d8cd98f00b204e9800998ecf8427e and CVE-2024-3400"}
        )
        validate_event(event)
        self.assertIn("d41d8cd98f00b204e9800998ecf8427e", event.values_of("md5"))
        self.assertIn("CVE-2024-3400", event.values_of("cve"))

    def test_matches_existing_process_is_lab_safe(self):
        """Same inputs, same verdicts as pipeline/process.py."""
        from app.validator import is_lab_safe

        cases = [
            ("ipv4", "192.0.2.5", True),
            ("ipv4", "198.51.100.7", True),
            ("ipv4", "203.0.113.10", True),
            ("ipv4", "45.33.32.156", False),
            ("ipv4", "10.0.0.1", False),
            ("domain", "host.example", True),
            ("domain", "host.test", True),
            ("domain", "mail.example.com", True),
            ("domain", "acmecorp.com", False),
            ("email", "a@corp.example.com", True),
            ("email", "a@gmail.com", False),
            ("url", "http://x.example/path", True),
            ("url", "http://evil.ru/path", False),
        ]
        for type_, value, expected in cases:
            self.assertEqual(is_lab_safe(type_, value), expected, f"{type_} {value}")


class TestSchemaRoundTrip(unittest.TestCase):
    def test_to_dict_from_dict(self):
        event = normalize(leak(url="https://b.com/login", username="a@b.com"))
        validate_event(event)
        enrich(event)
        RiskEngine(ASSETS).score(event)
        restored = CanonicalEvent.from_dict(event.to_dict())
        self.assertEqual(restored.id, event.id)
        self.assertEqual(restored.risk.score, event.risk.score)
        self.assertEqual(len(restored.observables), len(event.observables))

    def test_publishable_rules(self):
        empty = CanonicalEvent(source="x", event_type="other")
        self.assertFalse(is_publishable(empty))
        post = CanonicalEvent(source="x", event_type="ransomware_post")
        self.assertTrue(is_publishable(post))


class TestEndToEnd(unittest.TestCase):
    """The full chain, with fake storage/producer — the same path main.py runs."""

    def setUp(self):
        from app.config import PipelineConfig
        from app.main import EventProcessor

        class FakeStorage:
            mongo_available = False
            minio_available = False

            def __init__(self):
                self.saved = []

            def save_event(self, event_dict):
                self.saved.append(event_dict)
                return True

            def save_raw(self, *_args):
                return ""

            def health(self):
                return {"mongo": False, "minio": False}

        class FakeProducer:
            def __init__(self):
                self.published = []
                self.dead = []

            def publish_event(self, event_dict):
                self.published.append(event_dict)
                return True

            def publish_dead_letter(self, body, reason):
                self.dead.append((body, reason))
                return True

        config = PipelineConfig()
        object.__setattr__(config, "assets_file", "/nonexistent")
        self.storage = FakeStorage()
        self.producer = FakeProducer()
        self.processor = EventProcessor(config, self.storage, self.producer)
        self.processor.risk_engine = RiskEngine(ASSETS)

    def test_good_event_flows_through(self):
        self.processor.process(leak(username="ceo@acmecorp.com", severity="high"), "{}")
        self.assertEqual(len(self.producer.published), 1)
        published = self.producer.published[0]
        self.assertEqual(published["source"], "leakradar")
        self.assertIn("ceo@acmecorp.com", published["risk"]["matched_assets"])
        self.assertEqual(len(self.storage.saved), 1)

    def test_duplicate_not_published_twice(self):
        message = leak(username="ceo@acmecorp.com", severity="high")
        self.processor.process(dict(message), "{}")
        self.processor.process(dict(message), "{}")
        self.assertEqual(len(self.producer.published), 1)
        self.assertEqual(self.processor.stats["duplicates"], 1)

    def test_bad_message_dead_lettered(self):
        self.processor.process({"no": "source"}, '{"no":"source"}')
        self.assertEqual(len(self.producer.dead), 1)
        self.assertEqual(len(self.producer.published), 0)




class TestAssetsReloadWithoutRestart(unittest.TestCase):
    """Adding a monitor must be the ONLY action a person takes.

    Assets used to be read once at boot, so a collector could refresh the
    generated file every hour and the running pipeline would keep scoring
    against its boot-time list. Leaks for a newly monitored asset arrived,
    matched nothing, scored as a stranger's problem and were buried -- with
    no error anywhere to explain it.
    """

    def setUp(self):
        import json as _json
        import tempfile

        from app.config import PipelineConfig
        from app.main import EventProcessor

        self.dir = tempfile.mkdtemp()
        self.generated = os.path.join(self.dir, "assets.leakradar.json")
        with open(os.path.join(self.dir, "assets.json"), "w") as fh:
            _json.dump({"domains": ["known.example"]}, fh)

        class Storage:
            mongo_available = minio_available = False
            def save_event(self, e): return True
            def save_raw(self, *a): return ""
            def health(self): return {}

        class Producer:
            def __init__(self): self.published = []
            def publish_event(self, e): self.published.append(e); return True
            def publish_dead_letter(self, b, r): return True

        config = PipelineConfig()
        object.__setattr__(config, "assets_file", os.path.join(self.dir, "assets.json"))
        object.__setattr__(config, "store_raw", False)
        self.producer = Producer()
        self.processor = EventProcessor(config, Storage(), self.producer)

    def _write_generated(self, domains):
        import json as _json
        with open(self.generated, "w") as fh:
            _json.dump({"domains": domains}, fh)

    def test_a_new_asset_file_is_picked_up_without_restarting(self):
        self.assertNotIn("new.example", self.processor.risk_engine.domains)
        self._write_generated(["new.example"])
        self.assertTrue(self.processor.reload_assets_if_changed(every_seconds=0),
                        "the pipeline did not notice the new asset file")
        self.assertIn("new.example", self.processor.risk_engine.domains)
        self.assertIn("known.example", self.processor.risk_engine.domains)

    def test_an_edit_to_an_existing_file_is_picked_up(self):
        self._write_generated(["first.example"])
        self.processor.reload_assets_if_changed(every_seconds=0)
        self._write_generated(["first.example", "second.example"])
        self.processor.reload_assets_if_changed(every_seconds=0)
        self.assertIn("second.example", self.processor.risk_engine.domains)

    def test_no_reload_when_nothing_changed(self):
        self._write_generated(["x.example"])
        self.assertTrue(self.processor.reload_assets_if_changed(every_seconds=0))
        self.assertFalse(self.processor.reload_assets_if_changed(every_seconds=0),
                         "reloaded despite no change")

    def test_the_check_is_rate_limited(self):
        """Two stat() calls a minute, not per message."""
        self._write_generated(["y.example"])
        self.assertFalse(self.processor.reload_assets_if_changed(every_seconds=3600))

    def test_a_newly_monitored_domain_actually_scores(self):
        """End to end: the whole point of the reload."""
        from app.validator import set_lab_mode
        set_lab_mode(False)
        self._write_generated(["justadded.example"])
        self.processor.reload_assets_if_changed(every_seconds=0)
        self.processor.process({
            "source": "leakradar", "id": "z",
            "url": "https://vpn.justadded.example/login",
            "username": "a@justadded.example", "is_email": True,
            "category": "employees", "unlocked": False,
        }, "{}")
        published = self.producer.published[-1]
        self.assertIn("justadded.example", published["risk"]["matched_assets"])






class TestANewMonitorScoresOnTheNextLeak(unittest.TestCase):
    """The requirement, stated as the only thing that actually matters.

    'Add a monitor at LeakRadar and the platform knows' means exactly one
    observable thing: the NEXT leak that mentions it is scored as ours. Not
    that a file was written, not that a timer fired -- those were proxies, and
    chasing them is what turned a simple feature into a week of debugging.
    """

    def setUp(self):
        import json as _json
        import tempfile

        from app.config import PipelineConfig
        from app.main import EventProcessor
        from app.validator import set_lab_mode

        set_lab_mode(False)
        self.dir = tempfile.mkdtemp()
        with open(os.path.join(self.dir, "assets.json"), "w") as fh:
            _json.dump({"domains": []}, fh)

        class Storage:
            mongo_available = minio_available = False
            def save_event(self, e): return True
            def save_raw(self, *a): return ""
            def health(self): return {}

        class Producer:
            def __init__(self): self.published = []
            def publish_event(self, e): self.published.append(e); return True
            def publish_dead_letter(self, b, r): return True

        config = PipelineConfig()
        object.__setattr__(config, "assets_file", os.path.join(self.dir, "assets.json"))
        object.__setattr__(config, "store_raw", False)
        self.producer = Producer()
        self.processor = EventProcessor(config, Storage(), self.producer)

    def _leak(self, who):
        return {"source": "leakradar", "id": who,
                "url": "https://vpn.newlymonitored.example/login",
                "username": f"{who}@newlymonitored.example", "is_email": True,
                "category": "employees", "unlocked": False}

    def _add_monitor(self, domain):
        import json as _json
        with open(os.path.join(self.dir, "assets.leakradar.json"), "w") as fh:
            _json.dump({"domains": [domain]}, fh)
        self.processor._assets_checked = 0      # the 5s guard, not the mechanism

    def test_before_and_after(self):
        self.processor.process(self._leak("ahmad"), "{}")
        before = self.producer.published[-1]["risk"]
        self.assertEqual(before["matched_assets"], [])

        self._add_monitor("newlymonitored.example")

        self.processor.process(self._leak("mohammad"), "{}")
        after = self.producer.published[-1]["risk"]
        self.assertIn("newlymonitored.example", after["matched_assets"],
                      "a newly monitored domain did not count on the next leak")
        self.assertGreater(after["score"], before["score"],
                           "the score did not rise after the asset was added")

    def test_no_restart_and_no_timer_involved(self):
        """Nothing is scheduled; the check rides on the arriving message."""
        self._add_monitor("newlymonitored.example")
        self.processor.process(self._leak("sara"), "{}")
        self.assertIn("newlymonitored.example",
                      self.producer.published[-1]["risk"]["matched_assets"])

    def test_repeated_messages_do_not_re_read_constantly(self):
        """A stat() per message is cheap, but not on every single one."""
        self._add_monitor("newlymonitored.example")
        self.processor.process(self._leak("a"), "{}")
        self.assertFalse(self.processor.reload_assets_if_changed(),
                         "re-read again immediately; the guard is not working")





class TestAssetFilesCannotFailSilently(unittest.TestCase):
    """A save from Notepad must not empty the asset list without a word.

    PowerShell's `Set-Content -Encoding UTF8` and several Windows editors write
    a byte-order mark. json.loads rejects it, and the loader used to swallow
    that and move on -- so the file was there, looked right when opened, and
    matched nothing. Every leak then scored as a stranger's problem with no
    error anywhere to explain it.
    """

    def setUp(self):
        import tempfile
        self.dir = tempfile.mkdtemp()

    def _config(self):
        from app.config import PipelineConfig
        config = PipelineConfig()
        object.__setattr__(config, "assets_file", os.path.join(self.dir, "assets.json"))
        return config

    def test_a_file_with_a_byte_order_mark_still_loads(self):
        with open(os.path.join(self.dir, "assets.json"), "wb") as fh:
            fh.write(b'\xef\xbb\xbf{"domains":["bom.example"]}')
        assets = self._config().load_assets()
        self.assertIn("bom.example", assets["domains"],
                      "a BOM emptied the asset list")

    def test_a_malformed_file_is_reported_not_swallowed(self):
        with open(os.path.join(self.dir, "assets.json"), "w") as fh:
            fh.write('{"domains": [')
        config = self._config()
        config.load_assets()
        self.assertTrue(config.asset_errors, "a broken asset file was ignored in silence")
        self.assertIn("assets.json", config.asset_errors[0])

    def test_one_broken_file_does_not_lose_the_others(self):
        import json as _json
        with open(os.path.join(self.dir, "assets.json"), "w") as fh:
            _json.dump({"domains": ["good.example"]}, fh)
        with open(os.path.join(self.dir, "assets.broken.json"), "w") as fh:
            fh.write("not json at all")
        config = self._config()
        assets = config.load_assets()
        self.assertIn("good.example", assets["domains"])
        self.assertTrue(config.asset_errors)

    def test_errors_clear_once_the_file_is_fixed(self):
        import json as _json
        path = os.path.join(self.dir, "assets.json")
        with open(path, "w") as fh:
            fh.write("{oops")
        config = self._config()
        config.load_assets()
        self.assertTrue(config.asset_errors)
        with open(path, "w") as fh:
            _json.dump({"domains": ["fixed.example"]}, fh)
        config.load_assets()
        self.assertEqual(config.asset_errors, [], "the error stuck after the fix")


class TestHeartbeat(unittest.TestCase):
    """An idle pipeline must say something, or 'quiet' and 'dead' look alike."""

    def setUp(self):
        import tempfile

        from app.main import EventProcessor

        class Storage:
            mongo_available = minio_available = False
            def save_event(self, e): return True
            def save_raw(self, *a): return ""
            def health(self): return {"mongo": False, "minio": False}

        class Producer:
            def publish_event(self, e): return True
            def publish_dead_letter(self, b, r): return True

        from app.config import PipelineConfig
        config = PipelineConfig()
        object.__setattr__(config, "assets_file",
                           os.path.join(tempfile.mkdtemp(), "assets.json"))
        self.processor = EventProcessor(config, Storage(), Producer())

    def test_a_heartbeat_needs_no_messages(self):
        self.processor.heartbeat()
        self.assertEqual(self.processor.stats["heartbeats"], 1)
        self.assertEqual(self.processor.stats["received"], 0)

    def test_every_heartbeat_logs(self):
        """The first version reported on a 60s timer of its own while the
        heartbeat ran every 30s, so the service was silent for a full minute
        and 'it reports in every 30 seconds' was untrue."""
        lines = []
        import app.main as main_module
        original = main_module.logger.info
        main_module.logger.info = lambda msg, extra=None, **k: lines.append((msg, extra or {}))
        try:
            self.processor.heartbeat()
            self.processor.heartbeat()
        finally:
            main_module.logger.info = original
        stats = [e for m, e in lines if m == "pipeline stats"]
        self.assertEqual(len(stats), 2, "a heartbeat produced no log line")
        self.assertEqual(stats[-1]["heartbeats"], 2)
        self.assertIn("monitored_assets", stats[-1])

    def test_a_broken_asset_file_rides_along_on_every_report(self):
        """The failure that looks like silence must be visible in the logs."""
        self.processor.config.asset_errors.append("assets.json: boom")
        lines = []
        import app.main as main_module
        original = main_module.logger.info
        main_module.logger.info = lambda msg, extra=None, **k: lines.append(extra or {})
        try:
            self.processor.heartbeat()
        finally:
            main_module.logger.info = original
        self.assertIn("asset_errors", lines[-1])

    @unittest.skipIf(importlib.util.find_spec("pika") is None, "needs pika")
    def test_the_consume_loop_calls_it_without_any_message(self):
        """The loop returns on a timer, so this runs on an empty queue."""
        from app.config import RabbitConfig
        from app.consumer import Consumer

        beats = []

        class FakeConnection:
            def __init__(self, consumer): self.consumer = consumer; self.calls = 0
            def process_data_events(self, time_limit=None):
                self.calls += 1
                if self.calls >= 3:
                    self.consumer._stopping = True

        consumer = Consumer(RabbitConfig(), lambda p, b: True,
                            on_idle=lambda: beats.append(1), idle_seconds=0.01)
        consumer.connection = FakeConnection(consumer)
        consumer._consume_loop()
        self.assertGreaterEqual(len(beats), 2, "the idle callback never ran")

    @unittest.skipIf(importlib.util.find_spec("pika") is None, "needs pika")
    def test_a_failing_heartbeat_does_not_stop_consuming(self):
        from app.config import RabbitConfig
        from app.consumer import Consumer

        class FakeConnection:
            def __init__(self, consumer): self.consumer = consumer; self.calls = 0
            def process_data_events(self, time_limit=None):
                self.calls += 1
                if self.calls >= 3:
                    self.consumer._stopping = True

        def boom():
            raise RuntimeError("disk gone")

        consumer = Consumer(RabbitConfig(), lambda p, b: True, on_idle=boom)
        consumer.connection = FakeConnection(consumer)
        consumer._consume_loop()                      # must not raise
        self.assertGreaterEqual(consumer.connection.calls, 3)



class TestRawFileHits(unittest.TestCase):
    """The dataset the live account actually produces.

    Every one of the 20 notification runs on the real account is
    dataset='raw_files'. The credential mapping cannot read that shape: it has
    no url and no username, so it raised LeakRadarShapeError and every genuine
    finding went to the dead-letter queue. These tests pin the second mapping
    against the captured shape, not against a guess -- the same mistake that
    already cost this integration one full rewrite.
    """

    def test_the_monitored_asset_becomes_the_observable(self):
        # The item names nothing of ours. The resolved monitor is the only
        # indicator there is, so if this regresses the finding matches no asset.
        event = normalize(raw_file_hit(value="45.33.32.156"))
        pairs = {(o.type, o.value) for o in event.observables}
        self.assertIn(("ipv4", "45.33.32.156"), pairs)

    def test_a_monitored_ip_is_typed_ipv4_not_domain(self):
        # LeakRadar has no 'ip' notification type, so a monitored address
        # arrives typed 'raw'. Filing it as a domain would make the risk engine
        # -- which matches IPs only against the ips list -- never match it.
        from app.normalizers.leakradar import _observable_type_of

        table = {
            "45.33.32.156": "ipv4",
            "94.231.199.98": "ipv4",
            "203.0.113.7/32": "ipv4",
            "2001:db8::1": "ipv6",
            "acmecorp.com": "domain",
            "*.acmecorp.com": "domain",
            "ceo@acmecorp.com": "email",
        }
        for value, expected in table.items():
            with self.subTest(value=value):
                self.assertEqual(_observable_type_of(value), expected)

    def test_a_raw_file_hit_on_our_ip_is_not_scored_as_noise(self):
        # The whole point of resolving the monitor: this must land in a band a
        # human will look at, not at the bottom of the queue.
        event = RiskEngine(ASSETS).score(validate_event(normalize(raw_file_hit())))
        self.assertIn("45.33.32.156", event.risk.matched_assets)
        self.assertIn(event.risk.level, ("high", "critical"))

    def test_the_file_name_sets_the_severity(self):
        cases = {
            "All Passwords.txt": ("high", "credential-leak"),
            "ImportantAutofills.txt": ("high", "autofill-data"),
            "Cookies/chrome.txt": ("high", "session-cookies"),
            "Brave_Default_Wallets.txt": ("high", "crypto-wallet"),
            "Browsing History.txt": ("medium", "browser-artifacts"),
            "UserInformation.txt": ("medium", "host-profile"),
        }
        for name, (severity, tag) in cases.items():
            with self.subTest(file=name):
                event = normalize(raw_file_hit(entry_path=f"dump.bin/22.09.2026/{name}"))
                self.assertEqual(event.severity, severity)
                self.assertIn(tag, event.tags)

    def test_an_unrecognised_file_name_does_not_claim_to_know(self):
        event = normalize(raw_file_hit(entry_path="dump.bin/22.09.2026/notes_xyz.dat"))
        self.assertEqual(event.severity, "medium")
        self.assertIn("does not say", event.description)

    def test_a_stealer_archive_is_recognised_from_its_folder(self):
        event = normalize(raw_file_hit())
        self.assertIn("stealer-log", event.tags)
        self.assertIn("infostealer", event.tags)

    def test_three_lines_in_one_file_stay_three_events(self):
        # run 204997 reported new_leaks_count=3: our address on three separate
        # lines of one passwords file. Those are three leaked entries, and
        # dedup keys on the title -- collapsing them would understate it.
        hashes = {compute_hash(normalize(raw_file_hit(seq=n))) for n in (4, 10, 16)}
        self.assertEqual(len(hashes), 3)

    def test_the_same_line_twice_is_one_event(self):
        first = compute_hash(normalize(raw_file_hit(seq=4)))
        second = compute_hash(normalize(raw_file_hit(seq=4)))
        self.assertEqual(first, second)

    def test_an_unresolved_monitor_fails_loudly(self):
        # An event with no indicator would validate, match nothing, and be
        # dropped by is_publishable with a clean log line -- i.e. the findings
        # would stop arriving and the dashboard would just look quiet.
        from app.normalizers.leakradar import LeakRadarShapeError

        record = raw_file_hit()
        record.pop("notification_value")
        with self.assertRaises(LeakRadarShapeError) as caught:
            normalize(record)
        self.assertIn("14919", str(caught.exception))

    def test_no_password_field_is_ever_invented(self):
        event = normalize(raw_file_hit())
        self.assertFalse(event.meta["has_password"])
        self.assertFalse(event.meta["unlocked"])
        self.assertIn("locked", event.tags)

    def test_where_it_was_found_is_kept_in_meta(self):
        event = normalize(raw_file_hit(seq=10))
        self.assertEqual(event.meta["container_id"], 215414)
        self.assertEqual(event.meta["seq"], 10)
        self.assertEqual(event.meta["file_name"], "All Passwords.txt")
        self.assertEqual(event.meta["notification_run_id"], "204997")
        self.assertIn("All Passwords.txt", event.meta["entry_path"])

    def test_it_is_publishable_end_to_end(self):
        event = RiskEngine(ASSETS).score(validate_event(normalize(raw_file_hit())))
        self.assertTrue(is_publishable(event), event.validation_errors)

    def test_the_credential_mapping_is_untouched(self):
        # Dispatching on dataset must not change the shape that already worked.
        event = normalize(leak(url="https://vpn.acmecorp.com/", username="j.doe"))
        self.assertEqual(event.event_type, "credential_leak")
        self.assertIn("credential-leak", event.tags)
        self.assertNotIn("raw-file", event.tags)


class TestPublishedKeysReachTheConnector(unittest.TestCase):
    """The pipeline's output key must match what the connector binds.

    The companion to the collector-side guard. The collector published with
    `leakradar.leak` while the pipeline bound `collected.#`; a topic exchange
    does not fail on an unroutable message, so RabbitMQ accepted every publish,
    returned success and discarded it. Healthy container, clean logs, no data.

    This is the second half of the same seam: the pipeline builds its key at
    runtime out of the source name and the risk level, so a key that looks fine
    in config can still come out unroutable for a particular event. The real
    producer builds the key here -- not a copy of the format string.
    """

    # From compose/docker-compose.connector.yml: CONNECTOR_IN_ROUTING_KEY.
    CONNECTOR_BINDING = "processed.event.#"

    @staticmethod
    def _matches(binding: str, key: str) -> bool:
        """AMQP topic matching: '*' is one word, '#' is zero or more."""
        import re

        parts = []
        for word in binding.split("."):
            parts.append(r"[^.]+" if word == "*" else
                         r".*" if word == "#" else re.escape(word))
        pattern = "^" + r"\.".join(parts).replace(r"\.\.\*", r"(\..*)?") + "$"
        # '#' as a trailing word must also match the empty remainder.
        if binding.endswith(".#"):
            prefix = re.escape(binding[:-2])
            return bool(re.match(f"^{prefix}(\\..*)?$", key))
        return bool(re.match(pattern, key))

    def _key_for(self, event):
        from app.config import RabbitConfig
        from app.producer import Producer

        # A channel of None means nothing is dialled; _publish is replaced below
        # so no broker is touched, but the KEY is built by the real code.
        producer = Producer(RabbitConfig(), channel=None)
        captured = {}

        def fake_publish(exchange, routing_key, payload, headers=None):
            captured["key"] = routing_key
            return True

        producer._publish = fake_publish
        producer.published = 0
        producer.publish_event(event.to_dict())
        return captured["key"]

    @unittest.skipIf(importlib.util.find_spec("pika") is None, "needs pika")
    def test_every_risk_level_produces_a_routable_key(self):
        # Skipped rather than left to error, like its siblings above: outside the
        # container there is no pika, and a suite that reports FAILED for an
        # environmental reason teaches people to ignore a red result.
        engine = RiskEngine(ASSETS)
        events = [
            # One per band, plus the raw_files shape, because the key is built
            # from the risk level and a band nobody tested could be the one
            # that does not route.
            normalize(leak(url="https://vpn.acmecorp.com/", username="j.doe")),
            normalize(leak(url="https://shop.example.net/", username="stranger")),
            normalize(raw_file_hit(value="45.33.32.156")),
        ]
        seen = set()
        for event in events:
            engine.score(validate_event(event))
            key = self._key_for(event)
            seen.add(event.risk.level)
            self.assertTrue(
                self._matches(self.CONNECTOR_BINDING, key),
                f"the connector binds {self.CONNECTOR_BINDING!r} and would never "
                f"receive a message published with {key!r} -- RabbitMQ discards it "
                f"silently (risk level {event.risk.level})",
            )
        self.assertGreaterEqual(len(seen), 2, "the cases must span more than one band")

    def test_the_matcher_itself_is_not_vacuous(self):
        # A guard that always passes guards nothing.
        self.assertTrue(self._matches("processed.event.#", "processed.event.leakradar.high"))
        self.assertTrue(self._matches("processed.event.#", "processed.event"))
        self.assertTrue(self._matches("collected.#", "collected.unlocked"))
        self.assertFalse(self._matches("collected.#", "leakradar.unlocked"))
        self.assertFalse(self._matches("processed.event.#", "processed.eventful.x"))
        self.assertFalse(self._matches("processed.event.#", "dead.event"))


def unlocked_credential(username="g.abdlatif", url="http://45.33.32.156/",
                        password_length=2, **overrides):
    """A credential parsed out of an unlocked stealer block.

    This is what the approval watcher publishes after paying for a raw part: the
    stanza's url and username, and the FACT of a password with its length and
    strength -- never the password, which is dropped in the collector so it never
    reaches the queue or the archive.
    """
    record = {
        "source": "leakradar",
        "dataset": "stealer_logs",
        "id": "215414:dump.bin/RU_X/All Passwords.txt:4#17",
        "url": url,
        "username": username,
        "is_email": "@" in username,
        "unlocked": True,
        "category": "employees",
        "has_password": True,
        "password_length": password_length,
        "password_strength": 0,
        "software": "Google [Chrome] Default",
        "notification_value": "45.33.32.156",
        "notification_run_id": "204997",
    }
    record.update(overrides)
    return record


class TestAnUnlockedCredentialIsNotDowngraded(unittest.TestCase):
    """The two bugs that buried the most serious finding this platform can make.

    A credential unlocked out of a stealer block, for our own monitored host,
    with a 2-character password, came out risk LOW (36) with the reason "nothing
    of ours is named in this event". Two independent causes, both silent:

      1. The url was 'http://45.33.32.156/', so the host is an ADDRESS -- and the
         normalizer filed every host as a `domain`. The risk engine matches IP
         observables only against the `ips` list, so a monitored address arriving
         through a url matched nothing at all.

      2. `has_password` was derived from `bool(raw["password"])`. A parsed
         credential carries NO password field on purpose and states
         `has_password: True` instead, so it derived False -- switching off the
         escalation that makes a weak unlocked credential critical. The rule that
         protects the password was costing us the severity it exists to raise.

    Both together: confirmed, usable credentials on our own infrastructure,
    scored 36 out of 100, below the threshold anyone would look at.
    """

    def test_a_bare_address_in_a_url_is_typed_as_an_ip(self):
        event = normalize(unlocked_credential())
        pairs = {(o.type, o.value) for o in event.observables}
        self.assertIn(("ipv4", "45.33.32.156"), pairs)
        self.assertNotIn(("domain", "45.33.32.156"), pairs)

    def test_a_real_hostname_is_still_a_domain(self):
        event = normalize(unlocked_credential(url="https://vpn.acmecorp.com/login"))
        pairs = {(o.type, o.value) for o in event.observables}
        self.assertIn(("domain", "vpn.acmecorp.com"), pairs)

    def test_the_monitored_address_is_matched_through_the_url(self):
        event = RiskEngine(ASSETS).score(validate_event(normalize(unlocked_credential())))
        self.assertIn("45.33.32.156", event.risk.matched_assets)

    def test_a_stated_has_password_is_believed(self):
        event = normalize(unlocked_credential())
        self.assertTrue(event.meta["has_password"])

    def test_a_derived_has_password_still_works_for_api_records(self):
        # The API path has a real password field and no has_password, so deriving
        # must keep working for it.
        with_password = leak(url="https://x.example/", username="a", password="hunter2")
        self.assertTrue(normalize(with_password).meta["has_password"])
        without = leak(url="https://x.example/", username="a")
        self.assertFalse(normalize(without).meta["has_password"])

    def test_a_trivial_password_on_our_own_host_is_critical(self):
        event = RiskEngine(ASSETS).score(validate_event(normalize(unlocked_credential())))
        self.assertEqual(event.severity, "critical")
        self.assertEqual(event.risk.level, "critical")
        self.assertGreaterEqual(event.risk.score, 85)

    def test_the_length_is_kept_and_the_password_is_not(self):
        event = normalize(unlocked_credential(password_length=2))
        self.assertEqual(event.meta["password_length"], 2)
        blob = json_module.dumps(event.to_dict())
        for forbidden in ("password\":", "\"pass\""):
            self.assertNotIn("hunter", blob)
        self.assertNotIn("password_value", blob)

    def test_it_reaches_opencti(self):
        event = RiskEngine(ASSETS).score(validate_event(normalize(unlocked_credential())))
        self.assertTrue(is_publishable(event), event.validation_errors)


class TestAnUnlockedBlockIsNeverArchived(unittest.TestCase):
    """`text` had to be added to the redaction list.

    An unlocked raw part returns the file's contents in a field called `text` --
    31,297 characters of SOFT/URL/USER/PASS in the measured case. Nothing in
    redaction.py caught it: the key looks innocent and the passwords are inside
    the value. Had such a message reached storage, the archive would hold
    hundreds of plaintext credentials.

    The real defence is that the watcher parses the block in memory and never
    publishes it. This is the second line, for a replay or a new code path.
    """

    def test_a_leakradar_text_field_is_redacted(self):
        from app.redaction import redact

        payload = {
            "source": "leakradar",
            "text": "SOFT: Chrome\nURL: http://x/\nUSER: someone\nPASS: hunter2\n",
            "url": "http://x/",
        }
        cleaned, removed = redact(payload, source="leakradar")
        self.assertGreaterEqual(removed, 1)
        self.assertNotIn("hunter2", json_module.dumps(cleaned))
        # The non-secret field survives: redaction must not blank the event.
        self.assertEqual(cleaned["url"], "http://x/")

    def test_the_other_block_spellings_are_covered_too(self):
        from app.redaction import is_secret_key

        for key in ("text", "content", "body", "part", "block"):
            with self.subTest(key=key):
                self.assertTrue(is_secret_key(key, "leakradar"))


if __name__ == "__main__":
    unittest.main(verbosity=2)
