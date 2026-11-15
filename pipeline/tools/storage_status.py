#!/usr/bin/env python3
"""Report what is actually in MinIO and MongoDB, in a machine-readable form.

Called by scripts/verify_platform.ps1. It lives in a file rather than being
passed to `python -c` because quoting survives neither PowerShell nor
docker exec intact.

    python tools/storage_status.py
"""

from __future__ import annotations

import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from app.config import PipelineConfig  # noqa: E402
from app.storage import Storage  # noqa: E402

EXPECTED_BUCKETS = ("raw-data", "normalized-data", "reports", "evidence")


def main() -> int:
    config = PipelineConfig()
    storage = Storage(config.mongo, config.minio)
    storage.connect()

    # --- MinIO ---
    if not storage.minio_available:
        print("MINIO unreachable")
    else:
        for bucket in EXPECTED_BUCKETS:
            try:
                exists = storage._minio.bucket_exists(bucket)
                count = len(list(storage._minio.list_objects(bucket, recursive=True))) if exists else -1
                print(f"BUCKET {bucket} {'yes' if exists else 'no'} {count}")
            except Exception as exc:  # noqa: BLE001
                print(f"BUCKET {bucket} error -1 {exc}")

    # --- MongoDB ---
    if not storage.mongo_available:
        print("MONGO unreachable")
    else:
        try:
            database = storage._db
            for name in ("events", "dedup", "indicators", "dedup_ledger"):
                print(f"COLLECTION {name} {database[name].count_documents({})}")
            # Index health matters as much as the counts: without them the
            # dedup lookup turns into a full scan as the collection grows.
            print(f"INDEXES events {len(list(storage.events.list_indexes()))}")
            print(f"INDEXES dedup {len(list(storage.dedup.list_indexes()))}")
            ttl = [i for i in storage.dedup.list_indexes() if "expireAfterSeconds" in i]
            print(f"TTL dedup {'yes' if ttl else 'no'}")
        except Exception as exc:  # noqa: BLE001
            print(f"MONGO error {exc}")

    storage.close()
    return 0


if __name__ == "__main__":
    sys.exit(main())
