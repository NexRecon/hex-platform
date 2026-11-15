"""Ingestion gateway: the single entry point collectors hand their output to.

Deliberately a library, not a network service. The platform already has an
object store the collectors can reach, so adding an HTTP endpoint would mean a
new listener, new credentials and new failure modes for no gain (see README).

Delivery model
--------------
One batch = one immutable object in MinIO. NiFi lists the bucket, so a batch
that lands is a batch that will be processed; nothing is held in memory waiting
for a consumer. If MinIO is unreachable the batch is spooled to disk and picked
up by the next `flush_spool()`, so a collector never loses what it collected.

Records that fail structural validation never enter the pipeline: they go to the
dead-letter prefix with the reason attached, and stay replayable.
"""
import io
import json
import logging
import os
import time
import uuid
from datetime import datetime, timezone

from minio import Minio
from minio.error import S3Error

from . import datamode, envelope

log = logging.getLogger("ingestion.gateway")

RAW_PREFIX = "raw"
DEAD_LETTER_PREFIX = "dead-letter"

MAX_RETRIES = 5
BACKOFF_BASE = 0.5   # seconds; doubles each attempt


def _utc_parts():
    now = datetime.now(timezone.utc)
    return now.strftime("%Y"), now.strftime("%m"), now.strftime("%d"), now.strftime("%Y%m%dT%H%M%SZ")


class Gateway:
    def __init__(self, *, endpoint=None, access_key=None, secret_key=None,
                 mongo_uri=None, mongo_db=None, spool_dir=None):
        self.endpoint = endpoint or os.environ.get("MINIO_ENDPOINT", "minio:9000")
        self.client = Minio(
            self.endpoint,
            access_key=access_key or os.environ["MINIO_ROOT_USER"],
            secret_key=secret_key or os.environ["MINIO_ROOT_PASSWORD"],
            secure=False,   # lab: MinIO is internal-only, never published unencrypted
        )
        self.spool_dir = spool_dir or os.environ.get("INGEST_SPOOL_DIR", "/var/spool/ingest")
        self._mongo_uri = mongo_uri or os.environ.get("MONGO_URI")
        names = datamode.stores()          # lab or real data: never the same stores
        self.raw_bucket = names["raw_bucket"]
        self._mongo_db = mongo_db or names["mongo_db"]
        self._mongo = None

    # ---------------------------------------------------------------- storage

    def _mongo_coll(self, name):
        """Mongo is optional: losing the batch registry must not lose the batch."""
        if self._mongo is None:
            if not self._mongo_uri:
                return None
            try:
                from pymongo import MongoClient
                self._mongo = MongoClient(self._mongo_uri, serverSelectionTimeoutMS=3000)
                self._mongo.admin.command("ping")
            except Exception as e:                      # noqa: BLE001 - registry is best-effort
                log.warning("mongo unavailable, batch registry disabled: %s", e)
                self._mongo = False
        if self._mongo is False:
            return None
        return self._mongo[self._mongo_db][name]

    def _put(self, bucket, key, payload):
        """Write with exponential backoff. Raises if every attempt fails."""
        data = json.dumps(payload, ensure_ascii=False).encode()
        last = None
        for attempt in range(MAX_RETRIES):
            try:
                self.client.put_object(bucket, key, io.BytesIO(data), length=len(data),
                                       content_type="application/json")
                return len(data)
            except (S3Error, OSError) as e:
                last = e
                sleep = BACKOFF_BASE * (2 ** attempt)
                log.warning("put %s/%s failed (attempt %d/%d): %s - retry in %.1fs",
                            bucket, key, attempt + 1, MAX_RETRIES, e, sleep)
                time.sleep(sleep)
        raise last

    # ------------------------------------------------------------------ spool

    def _spool(self, key, payload):
        os.makedirs(self.spool_dir, exist_ok=True)
        path = os.path.join(self.spool_dir, key.replace("/", "__"))
        with open(path, "w", encoding="utf-8") as fh:
            json.dump({"key": key, "payload": payload}, fh, ensure_ascii=False)
        log.error("MinIO unreachable - batch spooled to %s", path)
        return path

    def flush_spool(self):
        """Re-send anything that was spooled while MinIO was down."""
        if not os.path.isdir(self.spool_dir):
            return 0
        sent = 0
        for name in sorted(os.listdir(self.spool_dir)):
            path = os.path.join(self.spool_dir, name)
            try:
                with open(path, encoding="utf-8") as fh:
                    item = json.load(fh)
                self._put(self.raw_bucket, item["key"], item["payload"])
                os.remove(path)
                sent += 1
            except Exception as e:                      # noqa: BLE001
                log.warning("spool replay failed for %s: %s", name, e)
        if sent:
            log.info("flushed %d spooled batch(es)", sent)
        return sent

    # ------------------------------------------------------------------ emit

    def emit(self, records, *, collector, source, data_type,
             collection_timestamp=None, source_ref=None, collector_version="1.0",
             metadata=None, batch_size=500):
        """Wrap and deliver collector output. Returns a per-batch report.

        `records` is whatever the collector produced - a list of dicts. Each one
        is stored verbatim under `raw_data`; nothing is reshaped here.
        """
        records = list(records)
        y, m, d, ts = _utc_parts()
        report = {"accepted": 0, "rejected": 0, "batches": [], "dead_letters": []}

        for offset in range(0, len(records), batch_size):
            chunk = records[offset:offset + batch_size]
            batch_id = f"{collector}-{ts}-{uuid.uuid4().hex[:8]}"
            key = f"{RAW_PREFIX}/{collector}/{y}/{m}/{d}/{batch_id}.json"
            raw_object = f"minio://{self.raw_bucket}/{key}"

            good, bad = [], []
            for rec in chunk:
                try:
                    env = envelope.build(
                        rec, collector=collector, source=source, data_type=data_type,
                        batch_id=batch_id, raw_object=raw_object,
                        collection_timestamp=collection_timestamp, source_ref=source_ref,
                        collector_version=collector_version, metadata=metadata,
                    )
                    envelope.validate(env)
                    good.append(env)
                except envelope.ValidationError as e:
                    bad.append({"reason": str(e), "stage": "gateway.validate",
                                "raw_data": rec, "collector": collector,
                                "source": source, "data_type": data_type,
                                "batch_id": batch_id,
                                "failed_at": envelope.utcnow()})

            if bad:
                dl_key = f"{DEAD_LETTER_PREFIX}/{collector}/{y}/{m}/{d}/{batch_id}.json"
                self._put(self.raw_bucket, dl_key, {"schema_version": envelope.SCHEMA_VERSION,
                                               "stage": "gateway", "items": bad})
                report["dead_letters"].append(f"minio://{self.raw_bucket}/{dl_key}")
                report["rejected"] += len(bad)

            if not good:
                continue

            payload = {
                "schema_version": envelope.SCHEMA_VERSION,
                "batch_id": batch_id,
                "collector": collector,
                "source": source,
                "data_type": data_type,
                "emitted_at": envelope.utcnow(),
                "count": len(good),
                "events": good,
            }
            try:
                size = self._put(self.raw_bucket, key, payload)
                status, spooled = "delivered", None
            except Exception:                            # noqa: BLE001
                spooled = self._spool(key, payload)
                size, status = 0, "spooled"

            report["accepted"] += len(good)
            report["batches"].append({"batch_id": batch_id, "key": key,
                                      "count": len(good), "status": status,
                                      "bytes": size, "spooled_to": spooled})

            coll = self._mongo_coll("ingest_batches")
            if coll is not None:
                coll.update_one({"batch_id": batch_id}, {"$set": {
                    "batch_id": batch_id, "collector": collector, "source": source,
                    "data_type": data_type, "raw_object": raw_object,
                    "count": len(good), "rejected": len(bad), "status": status,
                    "emitted_at": payload["emitted_at"],
                }}, upsert=True)

        return report
