"""End to end: each alert rule fires on data that went through the real pipeline.

gateway -> MinIO -> NiFi -> MongoDB / Elasticsearch / dead letters -> alerter -> ti-alerts

Needs core up and the NiFi flow deployed. Writes to the lab: one raw batch of
lab values plus one private address the safety gate refuses, a failed
collector_runs record marked `verification: tests/e2e`, and the alerts they
raise. It also adds one document to the reference set (ti-indicators) for the
known-indicator rule, and removes it again at the end.
"""
import hashlib
import os
import random
import time
import unittest
import uuid


import requests
from minio import Minio
from pymongo import MongoClient

from alerting.alerter import Elastic, Store, alert_id, parse_watchlist, run_pass
from collectors.framework.runner import run_one
from collectors.rss.collector import RssCollector
from ingestion import Gateway, datamode
from ingestion.envelope import dedup_key, event_id
from tests import fixtures

if datamode.mode() == "real":
    raise unittest.SkipTest("the end-to-end suites use synthetic data: run them with DATA_MODE=lab")

ES_URL = os.environ.get("ES_URL", "http://elasticsearch:9200")
ES_AUTH = ("elastic", os.environ.get("ELASTIC_PASSWORD", ""))
TIMEOUT = 180            # NiFi lists raw/ every 30 s
SOURCE = "lab-e2e-alerts"
NONCE = uuid.uuid4().hex[:10]
WATCHLIST = "LAB-APT-01+LAB-MALWARE-Xeno"


def ioc_id(ioc_type, value):
    return event_id(dedup_key("IOC", {"ioc_type": ioc_type, "value": value}, ""))


# one IOC per rule, plus one that must raise nothing; values are new every run,
# because alerts are raised for the first sighting only
WATCHED = {"ioc_type": "domain", "value": f"watch-{NONCE}.verify-alerts.example",
           "threat_actor": "LAB-APT-01", "malware": "LAB-MALWARE-Xeno"}
CRITICAL = {"ioc_type": "sha256", "value": hashlib.sha256(f"crit-{NONCE}".encode()).hexdigest(),
            "severity": "critical", "confidence": 97}
KNOWN = {"ioc_type": "domain", "value": f"known-{NONCE}.verify-alerts.example"}
QUIET = {"ioc_type": "domain", "value": f"quiet-{NONCE}.verify-alerts.example",
         "threat_actor": "LAB-APT-01", "severity": "critical", "confidence": 50}
# a private address: not an RFC 5737 lab value, so the NiFi gate refuses it
REFUSED = {"ioc_type": "ipv4", "value": "10.{}.{}.{}".format(*random.sample(range(1, 255), 3))}
REFERENCE_ID = f"e2e-{NONCE}"


class Alerts(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        cls.es = requests.Session()
        cls.es.auth = ES_AUTH
        # the known-indicator rule needs the value in the reference intel set first
        cls.es.put(f"{ES_URL}/ti-indicators/_doc/{REFERENCE_ID}?refresh=true", json={
            "lab_id": "LAB-E2E-REFERENCE", "ioc_type": "domain", "value": KNOWN["value"],
            "value_normalized": KNOWN["value"], "threat_actor": "LAB-APT-01",
            "malware": "LAB-MALWARE-Xeno", "source": "lab-e2e-reference",
            "tags": ["lab-e2e"], "lab": True}, timeout=30).raise_for_status()
        # removed again even if the rest of setUpClass fails
        cls.addClassCleanup(cls.es.delete, f"{ES_URL}/ti-indicators/_doc/{REFERENCE_ID}?refresh=true",
                            timeout=30)

        gw = Gateway()
        report = gw.emit([dict(r, lab=True) for r in (WATCHED, CRITICAL, KNOWN, QUIET, REFUSED)],
                         collector="e2e", source=SOURCE, data_type="IOC")
        batch = report["batches"][0]["batch_id"]

        # a collector pass whose every source is down
        with fixtures.fixture_network(down={fixtures.RSS_FEED, fixtures.ATOM_FEED}):
            run = run_one(gw, RssCollector(fixtures.collector_env()))
        run["verification"] = "tests/e2e"
        cls.db = MongoClient(os.environ["MONGO_URI"], serverSelectionTimeoutMS=5000)[
            os.environ.get("MONGO_DB", "osint")]
        cls.run_id = cls.db.collector_runs.insert_one(dict(run)).inserted_id

        cls.minio = Minio(os.environ.get("MINIO_ENDPOINT", "minio:9000"),
                          access_key=os.environ["MINIO_ROOT_USER"],
                          secret_key=os.environ["MINIO_ROOT_PASSWORD"], secure=False)
        refused_name = f"{ioc_id(REFUSED['ioc_type'], REFUSED['value'])}.json"
        deadline = time.monotonic() + TIMEOUT
        while time.monotonic() < deadline:
            stored = cls.db.ingest_events.count_documents({"provenance.batch_id": batch})
            dead = any(o.object_name.endswith(refused_name) for o in cls.minio.list_objects(
                "raw-data", prefix="dead-letter/nifi/", recursive=True))
            if stored == 4 and dead:
                break
            time.sleep(5)
        else:
            raise AssertionError("NiFi did not process the batch - is the flow running?")

        # the pass the alerter service runs every minute, run here and now
        # (if the service got there first, these alerts already exist)
        cls.options = dict(watchlist=parse_watchlist(WATCHLIST), min_confidence=90)
        cls.store, cls.elastic = Store(cls.db), Elastic(
            ES_URL, "ti_alerter", os.environ["ALERTER_ES_PASSWORD"])
        run_pass(cls.store, cls.elastic, cls.minio, **cls.options)

        cls.expected = {
            "watchlist": alert_id("watchlist", ioc_id("domain", WATCHED["value"])),
            "critical-ioc": alert_id("critical-ioc", ioc_id("sha256", CRITICAL["value"])),
            "known-indicator": alert_id("known-indicator", ioc_id("domain", KNOWN["value"])),
            "dead-letter": alert_id("dead-letter",
                                    f"nifi|{ioc_id(REFUSED['ioc_type'], REFUSED['value'])}"),
            "collector-failure": alert_id("collector-failure", str(cls.run_id)),
        }
        quiet = ioc_id("domain", QUIET["value"])
        cls.quiet = [alert_id(rule, quiet) for rule in ("watchlist", "critical-ioc", "known-indicator")]
        cls.alerts = cls.fetch(list(cls.expected.values()) + cls.quiet)

    @classmethod
    def fetch(cls, ids):
        resp = cls.es.post(f"{ES_URL}/ti-alerts/_mget", json={"ids": ids}, timeout=30)
        resp.raise_for_status()
        return {d["_id"]: d["_source"] for d in resp.json()["docs"] if d.get("found")}

    def alert(self, rule):
        found = self.alerts.get(self.expected[rule])
        self.assertIsNotNone(found, f"no {rule} alert")
        return found

    def test_watchlist(self):
        a = self.alert("watchlist")
        self.assertEqual((a["severity"], a["matched_ioc"], a["threat_actor"], a["malware"]),
                         ("high", WATCHED["value"], "LAB-APT-01", "LAB-MALWARE-Xeno"))

    def test_critical(self):
        a = self.alert("critical-ioc")
        self.assertEqual((a["severity"], a["matched_ioc"]), ("critical", CRITICAL["value"]))
        self.assertIn("confidence 97", a["message"])

    def test_known_indicator_carries_the_reference_context(self):
        a = self.alert("known-indicator")
        self.assertIn("LAB-APT-01 / LAB-MALWARE-Xeno", a["message"])
        self.assertIn("lab-e2e-reference", a["message"])

    def test_refused_value_raises_a_dead_letter_alert(self):
        a = self.alert("dead-letter")
        self.assertEqual((a["severity"], a["matched_ioc"], a["source"]),
                         ("medium", REFUSED["value"], SOURCE))

    def test_failed_collector_pass(self):
        a = self.alert("collector-failure")
        self.assertEqual((a["severity"], a["collector"]), ("medium", "rss"))
        self.assertIn("2 source(s) failed", a["message"])

    def test_an_ioc_matching_no_rule_raises_nothing(self):
        # one watched name alone, critical below the confidence floor, not in the reference set
        self.assertEqual([i for i in self.quiet if i in self.alerts], [])

    def test_a_second_pass_leaves_existing_alerts_alone(self):
        run_pass(self.store, self.elastic, self.minio, **self.options)
        again = self.fetch(list(self.expected.values()))
        self.assertEqual({i: a["created_at"] for i, a in again.items()},
                         {i: self.alerts[i]["created_at"] for i in again})


if __name__ == "__main__":
    unittest.main()
