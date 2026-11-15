"""End to end: the five real collectors on fixtures, through the live lab pipeline.

Only the network is replaced (see tests/fixtures.py). The runner, redaction,
derive(), the ingestion gateway, MinIO, NiFi, Elasticsearch and MongoDB are the
real ones, so this writes to the lab: raw batches, events, dead letters, and
one collector_runs record per collector marked `verification: tests/e2e`.
Re-running is safe - event ids are deterministic, so the same documents are
updated rather than duplicated.

Needs core up and the NiFi flow deployed (.\\scripts\\nifi_deploy.ps1).
"""
import hashlib
import os
import time
import unittest
from collections import Counter
from datetime import datetime, timezone


import requests
from pymongo import MongoClient

from experimental.ahmia.collector import AhmiaCollector
from collectors.framework.runner import record_run, run_one
from experimental.paste.collector import PasteCollector
from collectors.rss.collector import RssCollector
from collectors.telegram.collector import TelegramCollector
from experimental.torbot.collector import TorBotCollector
from ingestion import Gateway, datamode
from ingestion.envelope import dedup_key, event_id
from tests import fixtures

if datamode.mode() == "real":
    raise unittest.SkipTest("the end-to-end suites use synthetic data: run them with DATA_MODE=lab")

ES_URL = os.environ.get("ES_URL", "http://elasticsearch:9200")
ES_AUTH = ("elastic", os.environ.get("ELASTIC_PASSWORD", ""))
MARKER = "tests/e2e"
TIMEOUT = 180            # NiFi lists raw/ every 30 s


def ioc_id(ioc_type, value):
    return event_id(dedup_key("IOC", {"ioc_type": ioc_type, "value": value}, ""))


def parse(ts):
    return datetime.fromisoformat(ts)


# (type, value, source, first_seen); None = the collection time, because the
# source gives no date of its own
EXPECTED = [
    ("url", "http://verify-rss-c2.example/gate.php", "rss:feeds.lab.example",
     "2026-09-20T06:00:00+00:00"),
    ("sha256", fixtures.GUIDLESS_SHA, "rss:feeds.lab.example", None),
    ("email", "ops@verify-atom.test", "rss:atom.lab.example", "2026-09-19T10:00:00+00:00"),
    ("email", "vendor@verify-ahmia.example", "ahmia", None),
    ("url", "https://verify-tor-mirror.test/login", f"torbot:{fixtures.ONION_B}", None),
    ("email", "leak@verify-paste.example", "paste:paste.lab.example", None),
    ("md5", fixtures.PASTE_MD5, "paste:paste.lab.example", None),
    ("url", "https://verify-tg.example/login", "telegram:lab_verify_channel",
     "2026-09-21T06:00:00+00:00"),
]
# the mock generator draws from the same RFC 5737 ranges and may emit one of
# these addresses at any time, overwriting source and first_seen - so they are
# only checked for arrival
EXPECTED_IPV4 = ["203.0.113.201", "198.51.100.77", "192.0.2.44", "198.51.100.203"]
REFUSED_BY_GATE = [f"http://{fixtures.ONION_A}/", fixtures.TORBOT_SEED,
                   fixtures.TORBOT_SEED + "thread/2"]
CONTENT = {"RSS_ITEM": 4, "ONION_CONTENT": 3, "PASTE_ITEM": 2, "TELEGRAM_MESSAGE": 1}
COLLECTED = {"rss": 4, "ahmia": 1, "torbot": 2, "paste": 2, "telegram": 1}

# a date ES cannot parse: until 2026-09-21 NiFi sent such a document to
# `success` and it vanished, while MongoDB kept the envelope
BAD_DATE = {"lab_id": "LAB-E2E-BADDATE", "ioc_type": "sha256",
            "value": hashlib.sha256(b"lab-e2e-bad-date").hexdigest(),
            "first_seen": "Mon, 21 Sep 2026 06:00:00 GMT", "tags": ["lab-e2e"], "lab": True}
BAD_DATE_ID = ioc_id("sha256", BAD_DATE["value"])

# threat context, as the mock collector's records carry it; the real collectors'
# IOCs above carry none and must leave these fields empty
CONTEXT = {"lab_id": "LAB-E2E-CONTEXT", "ioc_type": "sha256",
           "value": hashlib.sha256(b"lab-e2e-context").hexdigest(),
           "first_seen": "2026-09-21T04:00:00+00:00", "severity": "critical", "confidence": 90,
           "threat_actor": "LAB-APT-01", "malware": "LAB-MALWARE-Xeno",
           "campaign": "LAB-CAMPAIGN-001", "mitre_technique": "T1059",
           "tags": ["lab-e2e"], "lab": True}
CONTEXT_ID = ioc_id("sha256", CONTEXT["value"])
CONTEXT_FIELDS = ("severity", "confidence", "threat_actor", "malware", "campaign", "mitre_technique")


class Pipeline(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        cls.start = datetime.now(timezone.utc).replace(microsecond=0)
        cls.gw = Gateway()
        cls.batches = []
        emit = cls.gw.emit

        def recording_emit(*args, **kwargs):
            report = emit(*args, **kwargs)
            cls.batches.extend(b["batch_id"] for b in report["batches"])
            return report

        cls.gw.emit = recording_emit

        env = fixtures.collector_env()
        cls.runs = {}
        with fixtures.fixture_network():
            for collector in (RssCollector(env), AhmiaCollector(env), TorBotCollector(env),
                              PasteCollector(env),
                              fixtures.telegram_without_state(TelegramCollector(env))):
                run = run_one(cls.gw, collector)
                run["verification"] = MARKER
                record_run(cls.gw, run)
                cls.runs[collector.name] = run
        cls.gw.emit([BAD_DATE], collector="e2e", source="lab-e2e-bad-date", data_type="IOC")
        cls.gw.emit([CONTEXT], collector="e2e", source="lab-e2e-context", data_type="IOC")

        cls.mongo = MongoClient(os.environ["MONGO_URI"], serverSelectionTimeoutMS=5000)[
            os.environ.get("MONGO_DB", "osint")]
        cls.wait_for_nifi()

    @classmethod
    def observe(cls):
        ids = ([ioc_id(t, v) for t, v, _, _ in EXPECTED]
               + [ioc_id("ipv4", v) for v in EXPECTED_IPV4] + [BAD_DATE_ID, CONTEXT_ID])
        resp = requests.post(f"{ES_URL}/ti-observables/_mget", json={"ids": ids},
                             auth=ES_AUTH, timeout=10)
        resp.raise_for_status()
        cls.es = {d["_id"]: d["_source"] for d in resp.json()["docs"] if d.get("found")}
        cls.events = list(cls.mongo.ingest_events.find(
            {"provenance.batch_id": {"$in": cls.batches}}, {"_id": 0, "data_type": 1}))
        # the envelope this run wrote, not one left by an earlier run
        cls.context_envelope = cls.mongo.ingest_events.find_one(
            {"event_id": CONTEXT_ID, "provenance.batch_id": {"$in": cls.batches}})
        cls.dead = {o.object_name.rsplit("/", 1)[-1][:-len(".json")]
                    for o in cls.gw.client.list_objects("raw-data", prefix="dead-letter/nifi/",
                                                        recursive=True)
                    if o.last_modified >= cls.start}

    @classmethod
    def arrived(cls):
        stored = ([ioc_id(t, v) for t, v, _, _ in EXPECTED]
                  + [ioc_id("ipv4", v) for v in EXPECTED_IPV4] + [CONTEXT_ID])
        refused = [ioc_id("url", u) for u in REFUSED_BY_GATE] + [BAD_DATE_ID]
        content = Counter(e["data_type"] for e in cls.events)
        return (all(i in cls.es and parse(cls.es[i]["ingested_at"]) >= cls.start for i in stored)
                and all(i in cls.dead for i in refused)
                and all(content[t] >= n for t, n in CONTENT.items())
                and cls.context_envelope is not None)

    @classmethod
    def wait_for_nifi(cls):
        deadline = time.monotonic() + TIMEOUT
        while True:
            cls.observe()
            if cls.arrived() or time.monotonic() > deadline:
                return
            time.sleep(5)

    # ------------------------------------------------------------------ tests

    def test_collectors_report_what_they_collected(self):
        for name, count in COLLECTED.items():
            with self.subTest(collector=name):
                self.assertEqual((self.runs[name]["status"], self.runs[name]["collected"]),
                                 ("ok", count))

    def test_iocs_reach_elasticsearch_with_a_usable_first_seen(self):
        for ioc_type, value, source, first_seen in EXPECTED:
            with self.subTest(value=value):
                doc = self.es.get(ioc_id(ioc_type, value))
                self.assertIsNotNone(doc, "not in ti-observables - is the NiFi flow running?")
                self.assertGreaterEqual(parse(doc["ingested_at"]), self.start,
                                        "not (re)ingested by this run")
                self.assertEqual(doc["source"], source)
                self.assertEqual(doc["collector"], source.split(":")[0])
                if first_seen:
                    self.assertEqual(doc["first_seen"], first_seen)
                else:
                    self.assertGreaterEqual(parse(doc["first_seen"]), self.start)

    def test_ipv4_iocs_reach_elasticsearch(self):
        for value in EXPECTED_IPV4:
            with self.subTest(value=value):
                doc = self.es.get(ioc_id("ipv4", value))
                self.assertIsNotNone(doc)
                self.assertGreaterEqual(parse(doc["ingested_at"]), self.start)

    def test_content_reaches_mongodb(self):
        counts = Counter(e["data_type"] for e in self.events)
        for data_type, n in CONTENT.items():
            with self.subTest(data_type=data_type):
                self.assertEqual(counts[data_type], n)

    def test_onion_indicators_are_refused_by_the_lab_gate(self):
        for url in REFUSED_BY_GATE:
            with self.subTest(url=url):
                self.assertIn(ioc_id("url", url), self.dead)
                self.assertNotIn(ioc_id("url", url), self.es)

    def test_document_elasticsearch_rejects_is_dead_lettered(self):
        self.assertIn(BAD_DATE_ID, self.dead)
        self.assertNotIn(BAD_DATE_ID, self.es)

    def test_threat_context_reaches_elasticsearch(self):
        doc = self.es.get(CONTEXT_ID)
        self.assertIsNotNone(doc)
        # confidence arrives as a number, the rest as they were collected
        self.assertEqual({f: doc.get(f) for f in CONTEXT_FIELDS},
                         {f: CONTEXT[f] for f in CONTEXT_FIELDS})

    def test_iocs_without_context_leave_it_empty(self):
        doc = self.es.get(ioc_id("url", "http://verify-rss-c2.example/gate.php"))
        # null, not "": an empty string would show up as a blank bucket on the dashboard
        self.assertEqual({f: doc.get(f) for f in CONTEXT_FIELDS}, dict.fromkeys(CONTEXT_FIELDS))

    def test_ingested_at_is_the_gateway_time(self):
        # not NiFi's clock, so the full re-read after a flow redeploy leaves it alone
        self.assertEqual(self.es[CONTEXT_ID]["ingested_at"],
                         self.context_envelope["ingestion_timestamp"])


if __name__ == "__main__":
    unittest.main()
