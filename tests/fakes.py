"""Small stand-ins for pymongo and the MinIO client, for unit tests.

They implement only the calls the platform's code makes, with the same
semantics, so the real Store classes can be tested without a database.
"""
import io
import json

from bson import ObjectId

from ingestion.envelope import build


def stored_event(ioc_type, value, *, at, source="lab-rss-mock", day="2026-09-21",
                 data_type="IOC", collector="mock", **raw):
    """An ingest_events document as NiFi stores it, with an _id from `at`."""
    doc = build({"ioc_type": ioc_type, "value": value, **raw}, collector=collector, source=source,
                data_type=data_type, batch_id="b-1",
                raw_object=f"minio://raw-data/raw/{collector}/{day}/b-1.json",
                collection_timestamp=f"{day}T06:00:00+00:00")
    doc["_id"] = ObjectId.from_datetime(at)
    return doc


class FakeCursor(list):
    def sort(self, key, direction):
        return FakeCursor(sorted(self, key=lambda d: d[key], reverse=direction < 0))

    def limit(self, n):
        return FakeCursor(self[:n])


class FakeCollection:
    def __init__(self, docs=()):
        self.docs = {d["_id"]: d for d in docs}

    def find(self, flt):
        def match(d):
            return all(d.get(k) > v["$gt"] if isinstance(v, dict) else d.get(k) == v
                       for k, v in flt.items())
        return FakeCursor(d for d in self.docs.values() if match(d))

    def find_one(self, flt):
        return self.docs.get(flt["_id"])

    def update_one(self, flt, update, upsert=False):
        if any(isinstance(v, dict) and not v for v in update.values()):
            raise ValueError(f"MongoDB refuses an empty operator: {update}")
        d = self.docs.setdefault(flt["_id"], {"_id": flt["_id"]})
        d.update(update.get("$set", {}))
        for k, v in update.get("$inc", {}).items():
            d[k] = d.get(k, 0) + v
        for k, v in update.get("$max", {}).items():
            if k not in d or v > d[k]:
                d[k] = v


class FakeObject:
    def __init__(self, object_name, last_modified):
        self.object_name, self.last_modified = object_name, last_modified


class FakeMinio:
    """objects: {key: (last_modified, body dict)}"""

    def __init__(self, objects=None, down=False):
        self.objects = dict(objects or {})
        self.down = down

    def list_objects(self, bucket, prefix="", recursive=False):
        if self.down:
            raise OSError("MinIO unreachable")
        return [FakeObject(k, lm) for k, (lm, _) in self.objects.items() if k.startswith(prefix)]

    def get_object(self, bucket, key):
        body = io.BytesIO(json.dumps(self.objects[key][1]).encode())
        body.release_conn = lambda: None
        return body
