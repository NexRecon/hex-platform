"""End to end: an IOC collected by the pipeline reaches MISP through the publisher.

gateway -> MinIO -> NiFi (safety gate) -> MongoDB ingest_events -> publisher -> MISP

Needs core up, the NiFi flow deployed and MISP running (.\\scripts\\start.ps1 misp);
skipped when MISP cannot be reached. Writes to the lab: one raw batch, one IOC in
Elasticsearch and MongoDB, and one attribute in the MISP event
"OSINT lab feed: lab-e2e-misp <day>" - which the MISP -> OpenCTI connector will
import too if it runs. Each run uses a new value, so each run adds one attribute.
"""
import os
import time
import unittest
import uuid


import requests
from pymongo import MongoClient

from ingestion import Gateway, datamode
from misp.publisher import Misp, Store, attribute, event_uuid, publish_once

if datamode.mode() == "real":
    raise unittest.SkipTest("the end-to-end suites use synthetic data: run them with DATA_MODE=lab")

SOURCE = "lab-e2e-misp"
TIMEOUT = 180            # NiFi lists raw/ every 30 s
THREATS = {"threat_actor": "LAB-APT-01", "malware": "LAB-MALWARE-Xeno",
           "campaign": "LAB-CAMPAIGN-001"}


def misp_client():
    return Misp(os.environ.get("MISP_URL", "https://misp-core"), os.environ.get("MISP_KEY", ""),
                verify_tls=os.environ.get("MISP_VERIFY_TLS", "true").lower() == "true")


def misp_is_up():
    client = misp_client()
    try:
        return client.session.get(client.url + "/servers/getVersion", timeout=10).status_code == 200
    except requests.RequestException:
        return False


@unittest.skipUnless(misp_is_up(), "MISP is not running - start it with .\\scripts\\start.ps1 misp")
class MispPublishing(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        cls.misp = misp_client()
        cls.db = MongoClient(os.environ["MONGO_URI"], serverSelectionTimeoutMS=5000)[
            os.environ.get("MONGO_DB", "osint")]
        cls.value = f"e2e-{uuid.uuid4().hex[:12]}.verify-misp.example"
        report = Gateway().emit(
            [{"lab_id": "LAB-E2E-MISP", "ioc_type": "domain", "value": cls.value,
              "first_seen": "2026-09-21T05:00:00+00:00", "lab": True, **THREATS}],
            collector="e2e", source=SOURCE, data_type="IOC")
        batch = report["batches"][0]["batch_id"]

        # NiFi has to pass it through the safety gate into ingest_events first
        deadline = time.monotonic() + TIMEOUT
        cls.doc = None
        while cls.doc is None and time.monotonic() < deadline:
            cls.doc = cls.db.ingest_events.find_one({"provenance.batch_id": batch})
            if cls.doc is None:
                time.sleep(5)
        if cls.doc is None:
            raise AssertionError("the IOC never reached ingest_events - is the NiFi flow running?")

        # what the publisher service does every few minutes, done here and now;
        # several passes in case a backlog sits in front of this IOC
        store = Store(cls.db)
        for _ in range(10):
            publish_once(store, cls.misp)
            if store.state.find_one({"_id": "misp"})["last_id"] >= cls.doc["_id"]:
                break

        cls.day = cls.doc["collection_timestamp"][:10]
        cls.ev_uuid = event_uuid(SOURCE, cls.day)
        resp = cls.misp.session.get(f"{cls.misp.url}/events/view/{cls.ev_uuid}", timeout=30)
        resp.raise_for_status()
        cls.event = resp.json()["Event"]
        cls.found = [a for a in cls.event.get("Attribute", []) if a["value"] == cls.value]

    def test_the_ioc_is_an_attribute_of_its_source_and_day_event(self):
        self.assertEqual(self.event["info"], f"OSINT lab feed: {SOURCE} {self.day}")
        self.assertEqual(len(self.found), 1)
        attr = self.found[0]
        self.assertEqual((attr["type"], attr["category"], attr["to_ids"]),
                         ("domain", "Network activity", True))
        self.assertTrue(attr["first_seen"].startswith("2026-09-21T05:00:00"))

    def test_threat_names_ride_along_as_tags(self):
        tags = {t["name"] for t in self.found[0].get("Tag", [])}
        self.assertEqual(tags, set(THREATS.values()))

    def test_the_event_is_marked(self):
        tags = {t["name"] for t in self.event.get("Tag", [])}
        self.assertLessEqual({"tlp:clear", "lab:synthetic", f'osint-lab:source="{SOURCE}"'}, tags)
        self.assertEqual(self.event["distribution"], "0")

    def test_sending_it_again_changes_nothing(self):
        result = self.misp.add_attributes(self.ev_uuid, [attribute(self.doc, self.ev_uuid)])
        self.assertEqual(result, (0, 1, []))


if __name__ == "__main__":
    unittest.main()
