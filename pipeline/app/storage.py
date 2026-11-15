"""Platform storage: MongoDB for structured events, MinIO for raw payloads.

Design rule: storage must never take the pipeline down. Every method degrades
gracefully — if Mongo or MinIO is unreachable, we log it, flip the availability
flag, and keep processing. A missed archive copy is cheaper than a stalled
queue.
"""

from __future__ import annotations

import io
import json
from datetime import datetime, timedelta, timezone
from typing import Any

from .config import MinioConfig, MongoConfig
from .logger import get_logger

logger = get_logger(__name__)


class Storage:
    def __init__(self, mongo_cfg: MongoConfig, minio_cfg: MinioConfig) -> None:
        self.mongo_cfg = mongo_cfg
        self.minio_cfg = minio_cfg

        self._client = None
        self._db = None
        self.events = None
        self.dedup = None
        self.mongo_available = False

        self._minio = None
        self.minio_available = False

    # --- connection ---------------------------------------------------------

    def connect(self) -> None:
        self._connect_mongo()
        self._connect_minio()

    def _connect_mongo(self) -> None:
        if not self.mongo_cfg.enabled:
            logger.info("mongodb disabled by configuration")
            return
        try:
            from pymongo import ASCENDING, MongoClient

            self._client = MongoClient(self.mongo_cfg.uri, serverSelectionTimeoutMS=5000)
            self._client.admin.command("ping")
            self._db = self._client[self.mongo_cfg.database]
            self.events = self._db[self.mongo_cfg.events_collection]
            self.dedup = self._db[self.mongo_cfg.dedup_collection]

            self.events.create_index([("dedup_hash", ASCENDING)])
            self.events.create_index([("source", ASCENDING), ("observed_at", ASCENDING)])
            self.events.create_index([("risk.score", ASCENDING)])
            self.events.create_index([("id", ASCENDING)], unique=True)
            self.dedup.create_index([("hash", ASCENDING)], unique=True)
            # TTL housekeeping so the dedup collection does not grow forever.
            self.dedup.create_index(
                [("created_at", ASCENDING)],
                expireAfterSeconds=60 * 60 * 24 * 90,
            )

            self.mongo_available = True
            logger.info("mongodb connected", extra={"db": self.mongo_cfg.database})
        except Exception as exc:  # noqa: BLE001
            self.mongo_available = False
            logger.warning("mongodb unavailable, continuing without it", extra={"error": str(exc)})

    def _connect_minio(self) -> None:
        if not self.minio_cfg.enabled:
            logger.info("minio disabled by configuration")
            return
        try:
            import urllib3
            from minio import Minio

            # Without an explicit timeout the MinIO client inherits urllib3's
            # defaults, and a host that drops packets (rather than refusing the
            # connection) hangs the worker at startup instead of degrading.
            http_client = urllib3.PoolManager(
                timeout=urllib3.Timeout(connect=5.0, read=30.0),
                retries=urllib3.Retry(total=2, backoff_factor=0.2),
            )

            self._minio = Minio(
                self.minio_cfg.endpoint,
                access_key=self.minio_cfg.access_key,
                secret_key=self.minio_cfg.secret_key,
                secure=self.minio_cfg.secure,
                http_client=http_client,
            )
            if not self._minio.bucket_exists(self.minio_cfg.bucket):
                self._minio.make_bucket(self.minio_cfg.bucket)
            self.minio_available = True
            logger.info("minio connected", extra={"bucket": self.minio_cfg.bucket})
        except Exception as exc:  # noqa: BLE001
            self.minio_available = False
            logger.warning("minio unavailable, raw payloads will not be archived", extra={"error": str(exc)})

    def close(self) -> None:
        if self._client is not None:
            try:
                self._client.close()
            except Exception:  # noqa: BLE001
                pass

    # --- dedup support ------------------------------------------------------

    def seen_before(self, digest: str, ttl_days: int = 30) -> bool:
        """Atomic check-and-set: True if this hash was recorded within the TTL."""
        if not self.mongo_available or self.dedup is None:
            return False
        now = datetime.now(timezone.utc)
        cutoff = now - timedelta(days=ttl_days)

        # One atomic upsert, not a look-then-insert: with two pipeline replicas
        # both could look, both find nothing, and both insert the same hash —
        # the second insert would hit the unique index and the event would be
        # misjudged. ReturnDocument.BEFORE gives us the previous document (or
        # None when this call is the one that created it), so the decision and
        # the write happen in a single round trip that MongoDB serializes.
        from pymongo import ReturnDocument

        existing = self.dedup.find_one_and_update(
            {"hash": digest},
            {
                "$setOnInsert": {"created_at": now},
                "$set": {"last_seen": now},
                "$inc": {"count": 1},
            },
            upsert=True,
            return_document=ReturnDocument.BEFORE,
        )
        if existing is None:
            return False  # we just created it: first time seen
        last_seen = existing.get("last_seen") or existing.get("created_at")
        if last_seen is not None and last_seen.replace(tzinfo=timezone.utc) < cutoff:
            return False  # seen before, but longer ago than the TTL window
        return True

    def forget(self, digest: str) -> bool:
        """Undo a dedup record.

        Used when an event was marked as seen but then failed to reach the next
        stage: without this, the redelivered message would be dropped as a
        duplicate of itself and the event would be lost for good.
        """
        if not self.mongo_available or self.dedup is None:
            return False
        try:
            self.dedup.delete_one({"hash": digest})
            return True
        except Exception as exc:  # noqa: BLE001
            logger.warning("failed to roll back dedup record", extra={"error": str(exc), "hash": digest})
            return False

    # --- events -------------------------------------------------------------

    def classify_event(self, event_dict: dict) -> dict:
        from platform_common.classification import apply_classification
        if not self.mongo_available:
            event_dict.setdefault('meta', {})['classification_status'] = 'unavailable'
            return event_dict
        try:
            assets = list(self._db['asset_registry'].find({}, {'_id': 0}))
            categories = list(self._db['asset_categories'].find({}, {'_id': 0}))
            return apply_classification(event_dict, assets, categories)
        except Exception:
            logger.warning('classification unavailable; event retained for later classification')
            event_dict.setdefault('meta', {})['classification_status'] = 'unavailable'
            return event_dict

    def save_event(self, event_dict: dict[str, Any]) -> bool:
        if not self.mongo_available or self.events is None:
            return False
        try:
            self.events.update_one({"id": event_dict["id"]}, {"$set": event_dict}, upsert=True)
            return True
        except Exception as exc:  # noqa: BLE001
            logger.warning("failed to save event", extra={"error": str(exc), "event_id": event_dict.get("id")})
            return False

    # --- raw archive --------------------------------------------------------

    def save_raw(self, event_id: str, source: str, raw: Any) -> str:
        """Archive the untouched collector payload; returns an s3:// reference."""
        if not self.minio_available or self._minio is None:
            return ""
        try:
            day = datetime.now(timezone.utc).strftime("%Y/%m/%d")
            key = f"{source}/{day}/{event_id}.json"
            body = json.dumps(raw, ensure_ascii=False, default=str).encode("utf-8")
            self._minio.put_object(
                self.minio_cfg.bucket,
                key,
                io.BytesIO(body),
                length=len(body),
                content_type="application/json",
            )
            return f"s3://{self.minio_cfg.bucket}/{key}"
        except Exception as exc:  # noqa: BLE001
            logger.warning("failed to archive raw payload", extra={"error": str(exc), "event_id": event_id})
            return ""

    # --- health -------------------------------------------------------------

    def health(self) -> dict[str, bool]:
        return {"mongo": self.mongo_available, "minio": self.minio_available}
