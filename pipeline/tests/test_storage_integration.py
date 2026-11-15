"""Integration tests — these hit a REAL MongoDB and a REAL MinIO.

The other test file (test_pipeline.py) uses fakes, which proves the logic but
not that the drivers, credentials, indexes and buckets actually work. This file
closes that gap.

Run it from inside the pipeline container, where the services are reachable:

    docker compose @c exec pipeline-service python tests/test_storage_integration.py

Safety: it writes to a SEPARATE database (osint_selftest by default) and to
object keys under a '_selftest/' prefix, then deletes everything it created.
It never touches osint.events, osint.dedup or any real data.

If Mongo or MinIO is unreachable, every test is skipped rather than failed —
so running this outside the stack tells you 'not connected', not 'broken'.
"""

from __future__ import annotations

import os
import sys
import unittest
import uuid
from datetime import datetime, timedelta, timezone

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from app.config import MinioConfig, MongoConfig, PipelineConfig  # noqa: E402
from app.dedup import Deduplicator  # noqa: E402
from app.normalizer import normalize  # noqa: E402
from app.storage import Storage  # noqa: E402
from app.validator import validate_event  # noqa: E402

SELFTEST_DB = os.getenv("SELFTEST_MONGO_DB", "osint_selftest")
SELFTEST_SOURCE = "_selftest"


def build_storage() -> Storage:
    """Same settings as the service, but pointed at a throwaway database."""
    base = PipelineConfig()
    mongo = MongoConfig(
        uri=base.mongo.uri,
        database=SELFTEST_DB,
        events_collection="events",
        dedup_collection="dedup",
        enabled=True,
    )
    minio = MinioConfig(
        endpoint=base.minio.endpoint,
        access_key=base.minio.access_key,
        secret_key=base.minio.secret_key,
        bucket=base.minio.bucket,
        secure=base.minio.secure,
        enabled=True,
    )
    storage = Storage(mongo, minio)
    storage.connect()
    return storage


class StorageIntegrationTest(unittest.TestCase):
    storage: Storage
    created_objects: list[str]

    @classmethod
    def setUpClass(cls):
        cls.storage = build_storage()
        cls.created_objects = []
        health = cls.storage.health()
        print(f"\nmongo: {'connected' if health['mongo'] else 'NOT reachable'}"
              f" | minio: {'connected' if health['minio'] else 'NOT reachable'}\n")

    @classmethod
    def tearDownClass(cls):
        # Drop the throwaway database and remove any object we uploaded.
        try:
            if cls.storage.mongo_available and cls.storage._client is not None:
                cls.storage._client.drop_database(SELFTEST_DB)
                print(f"cleaned up: dropped database {SELFTEST_DB}")
        except Exception as exc:  # noqa: BLE001
            print(f"cleanup warning (mongo): {exc}")
        try:
            if cls.storage.minio_available and cls.storage._minio is not None:
                for key in cls.created_objects:
                    cls.storage._minio.remove_object(cls.storage.minio_cfg.bucket, key)
                if cls.created_objects:
                    print(f"cleaned up: removed {len(cls.created_objects)} test object(s) from MinIO")
        except Exception as exc:  # noqa: BLE001
            print(f"cleanup warning (minio): {exc}")
        cls.storage.close()

    def require_mongo(self):
        if not self.storage.mongo_available:
            self.skipTest("MongoDB not reachable from here")

    def require_minio(self):
        if not self.storage.minio_available:
            self.skipTest("MinIO not reachable from here")

    # --- MongoDB ------------------------------------------------------------

    def test_01_mongo_connects_and_creates_indexes(self):
        self.require_mongo()
        names = {index["name"] for index in self.storage.events.list_indexes()}
        self.assertIn("id_1", names, "the unique index on id is missing")
        dedup_names = {index["name"] for index in self.storage.dedup.list_indexes()}
        self.assertIn("hash_1", dedup_names)
        # The TTL index is what stops the dedup collection growing forever.
        ttl = [i for i in self.storage.dedup.list_indexes() if "expireAfterSeconds" in i]
        self.assertTrue(ttl, "dedup collection has no TTL index")

    def test_02_save_and_read_back_an_event(self):
        self.require_mongo()
        event = normalize({"source": "leakradar", "username": "a@corp.example.com", "url": "https://corp.example.com"})
        validate_event(event)
        event.source = SELFTEST_SOURCE
        payload = event.to_dict()

        self.assertTrue(self.storage.save_event(payload))
        stored = self.storage.events.find_one({"id": payload["id"]})
        self.assertIsNotNone(stored, "the event was not written to MongoDB")
        self.assertEqual(stored["source"], SELFTEST_SOURCE)
        self.assertEqual(len(stored["observables"]), len(payload["observables"]))
        self.assertEqual(stored["risk"]["score"], payload["risk"]["score"])

    def test_03_saving_the_same_event_twice_updates_not_duplicates(self):
        self.require_mongo()
        event = normalize({"source": "paste", "content": "203.0.113.10"})
        validate_event(event)
        payload = event.to_dict()
        payload["source"] = SELFTEST_SOURCE

        self.storage.save_event(payload)
        payload["title"] = "changed title"
        self.storage.save_event(payload)

        matches = list(self.storage.events.find({"id": payload["id"]}))
        self.assertEqual(len(matches), 1, "upsert created a second document")
        self.assertEqual(matches[0]["title"], "changed title")

    # --- dedup against the real database ------------------------------------

    def test_04_seen_before_is_false_then_true(self):
        self.require_mongo()
        digest = f"selftest-{uuid.uuid4().hex}"
        self.assertFalse(self.storage.seen_before(digest), "a brand new hash was reported as seen")
        self.assertTrue(self.storage.seen_before(digest), "a repeated hash was not detected")
        record = self.storage.dedup.find_one({"hash": digest})
        self.assertEqual(record["count"], 2, "the counter did not increment")

    def test_05_expired_hash_is_not_a_duplicate(self):
        self.require_mongo()
        digest = f"selftest-old-{uuid.uuid4().hex}"
        old = datetime.now(timezone.utc) - timedelta(days=40)
        self.storage.dedup.insert_one({"hash": digest, "created_at": old, "last_seen": old, "count": 1})
        # Older than the 30-day window: it must be treated as new again.
        self.assertFalse(self.storage.seen_before(digest, ttl_days=30))

    def test_06_deduplicator_uses_mongo_not_memory(self):
        self.require_mongo()
        dedup = Deduplicator(storage=self.storage, ttl_days=30)
        event = normalize({"source": "leakradar", "username": f"{uuid.uuid4().hex}@corp.example.com", "url": "https://corp.example.com"})
        validate_event(event)

        self.assertFalse(dedup.is_duplicate(event))
        # A fresh Deduplicator has an empty memory cache, so if this second call
        # still says 'duplicate', the verdict can only have come from MongoDB.
        fresh = Deduplicator(storage=self.storage, ttl_days=30)
        self.assertTrue(fresh.is_duplicate(event))
        self.assertEqual(fresh.stats["memory_fallbacks"], 0, "it silently fell back to memory")

    # --- MinIO --------------------------------------------------------------

    def test_07_raw_payload_is_archived_and_readable(self):
        self.require_minio()
        event_id = f"selftest-{uuid.uuid4().hex}"
        raw = {"source": SELFTEST_SOURCE, "secret": "value", "unicode": "تجربة"}

        ref = self.storage.save_raw(event_id, SELFTEST_SOURCE, raw)
        self.assertTrue(ref.startswith("s3://"), f"unexpected reference: {ref!r}")

        key = ref.split("/", 3)[3]
        type(self).created_objects.append(key)

        response = self.storage._minio.get_object(self.storage.minio_cfg.bucket, key)
        try:
            import json

            restored = json.loads(response.read().decode("utf-8"))
        finally:
            response.close()
            response.release_conn()

        self.assertEqual(restored, raw, "what came back is not what we stored")

    def test_08_bucket_exists(self):
        self.require_minio()
        self.assertTrue(
            self.storage._minio.bucket_exists(self.storage.minio_cfg.bucket),
            f"bucket {self.storage.minio_cfg.bucket} is missing",
        )

    # --- graceful degradation ----------------------------------------------

    def test_09_storage_disabled_does_not_raise(self):
        """The pipeline must survive storage being switched off."""
        offline = Storage(
            MongoConfig(uri="mongodb://nowhere:27017", database="x", enabled=False),
            MinioConfig(endpoint="nowhere:9000", enabled=False),
        )
        offline.connect()
        self.assertEqual(offline.health(), {"mongo": False, "minio": False})
        self.assertFalse(offline.save_event({"id": "x"}))
        self.assertEqual(offline.save_raw("x", "y", {}), "")
        self.assertFalse(offline.seen_before("x"))
        offline.close()

    def test_10_unreachable_storage_does_not_raise(self):
        """A wrong address must degrade, not crash the worker."""
        offline = Storage(
            MongoConfig(uri="mongodb://203.0.113.199:27017", database="x", enabled=True),
            MinioConfig(endpoint="203.0.113.199:9000", enabled=True),
        )
        offline.connect()  # must not raise
        self.assertFalse(offline.mongo_available)
        self.assertFalse(offline.save_event({"id": "x"}))
        offline.close()


if __name__ == "__main__":
    unittest.main(verbosity=2)
