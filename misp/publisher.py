"""MISP publisher: pipeline IOCs -> MISP, where the OpenCTI connector picks them up.

  python -m misp.publisher            # loop every MISP_PUBLISH_INTERVAL_SECONDS
  python -m misp.publisher --once     # one pass, then exit

docs/architecture.md routes threat intelligence through MISP: OpenCTI pulls
from MISP, never from Elasticsearch. This is the link from the pipeline to MISP.

Why it reads MongoDB instead of being a step in the NiFi flow
-------------------------------------------------------------
MISP is a heavy profile that only runs on demand. A NiFi step would fail for
every IOC while MISP is down, and its queue would back up until it stalled the
storage steps too. Reading `ingest_events` keeps the core pipeline independent
of MISP, and the publisher catches up from its watermark whenever MISP runs.
`ingest_events` only receives IOCs that passed the NiFi lab-safety gate, so
nothing the gate refused can reach MISP.

The watermark is the MongoDB `_id` of the last published event. NiFi upserts
on event_id, so the full re-read of raw/ after a flow redeploy updates
documents in place, creates no new _id, and publishes nothing twice.

Layout in MISP: one event per source and collection day, e.g.
"OSINT lab feed: lab-rss-mock 2026-09-21", and one attribute per IOC. Both
UUIDs are derived deterministically, so re-sending is harmless: MISP refuses
the duplicate and the publisher counts it as already done.
"""
import argparse
import logging
import os
import sys
import time
import uuid
from datetime import datetime, timedelta, timezone

import requests
import urllib3
from bson import ObjectId
from pymongo import MongoClient
from pymongo.errors import PyMongoError

from ingestion import datamode

logging.basicConfig(level=os.environ.get("LOG_LEVEL", "INFO"),
                    format="%(asctime)s [%(levelname)s] %(message)s")
log = logging.getLogger("misp.publisher")

# Namespace for event and attribute UUIDs. Fixed forever: changing it would
# make the publisher create a second copy of every MISP event.
NS_MISP = uuid.UUID("0b7e6f3c-2d4a-5e19-8c61-3f9a7d2e4b58")
STATE_ID = "misp"

# platform ioc_type -> (MISP type, MISP category); matches scripts/misp_seed.ps1
TYPES = {
    "ipv4": ("ip-dst", "Network activity"),
    "domain": ("domain", "Network activity"),
    "url": ("url", "Network activity"),
    "email": ("email-src", "Payload delivery"),
    "sha256": ("sha256", "Payload delivery"),
    "md5": ("md5", "Payload delivery"),
}
NAMES = datamode.stores()
REAL = NAMES["mode"] == "real"
# real data carries the environment's TLP (D8); lab data is synthetic and clear
EVENT_TAGS = ((os.environ.get("DEFAULT_TLP", "TLP:AMBER").lower(),) if REAL
              else ("tlp:clear", "lab:synthetic"))
# fields of a raw record that name a threat; carried as attribute tags so the
# OpenCTI connector (MISP_GUESS_THREAT_FROM_TAGS) can link the indicator to the
# intrusion set, malware or campaign of the same name
CONTEXT_FIELDS = ("threat_actor", "malware", "campaign")
DUPLICATE_ERRORS = {"A similar attribute already exists for this event.",
                    "The UUID provided is not unique"}
MAX_REJECTS_KEPT = 20


class PublishError(Exception):
    """MISP could not take this pass. The watermark stays and the pass is retried.

    This covers MISP being down and MISP refusing a whole request (a bad key,
    a missing permission): skipping would lose those IOCs without a trace,
    while a retry costs nothing because re-sending is harmless.
    """


# ---------------------------------------------------------------- mapping

def event_uuid(source, day):
    return str(uuid.uuid5(NS_MISP, f"event|{source}|{day}"))


def collection_day(doc):
    return (doc.get("collection_timestamp") or doc.get("ingestion_timestamp") or "")[:10]


def _iso(value):
    try:
        dt = datetime.fromisoformat(str(value))
    except (TypeError, ValueError):
        return None
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc).isoformat()


def attribute(doc, ev_uuid):
    """The MISP attribute for one IOC event from ingest_events."""
    raw = doc["raw_data"]
    misp_type, category = TYPES[raw["ioc_type"]]
    attr = {
        "uuid": str(uuid.uuid5(NS_MISP, f"attribute|{ev_uuid}|{doc['event_id']}")),
        "type": misp_type,
        "category": category,
        # the canonical value, computed once in ingestion/envelope.py - the same
        # value ti-observables holds
        "value": doc["dedup_key"].split("|", 2)[2],
        "to_ids": True,
        "distribution": "5",                           # inherit the event's
        "comment": f"{doc['collector']} / {doc['source']} - "
                   f"{doc.get('provenance', {}).get('raw_object')}",
    }
    seen = _iso(raw.get("first_seen")) or _iso(doc.get("collection_timestamp"))
    if seen:
        attr["first_seen"] = seen
    tags = [raw[f] for f in CONTEXT_FIELDS if isinstance(raw.get(f), str) and raw[f].strip()]
    if tags:
        attr["Tag"] = [{"name": t} for t in tags]
    return attr


def event(ev_uuid, source, day):
    return {"Event": {
        "uuid": ev_uuid,
        "info": f"OSINT {'feed' if REAL else 'lab feed'}: {source} {day}",
        "date": day,
        "distribution": "0",          # this organisation only
        "threat_level_id": "4",       # undefined: a feed, not an assessed incident
        "analysis": "0",              # initial
        "published": False,
        "Tag": [{"name": t} for t in EVENT_TAGS] + [{"name": f'osint-lab:source="{source}"'}],
    }}


# ------------------------------------------------------------------- MISP

class Misp:
    def __init__(self, url, key, verify_tls=True, timeout=60):
        self.url = url.rstrip("/")
        self.timeout = timeout
        self.session = requests.Session()
        self.session.headers.update({"Authorization": key, "Accept": "application/json",
                                     "Content-Type": "application/json"})
        self.session.verify = verify_tls
        if not verify_tls:
            # lab MISP has a self-signed certificate and is reached on an
            # internal network only; say so once instead of on every request
            urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

    def _post(self, path, body):
        try:
            resp = self.session.post(self.url + path, json=body, timeout=self.timeout)
        except requests.RequestException as e:
            raise PublishError(f"{path}: {type(e).__name__}: {e}") from None
        try:
            data = resp.json()
        except ValueError:
            raise PublishError(f"{path}: HTTP {resp.status_code}, not JSON") from None
        return resp.status_code, data if isinstance(data, dict) else {"message": data}

    def ensure_event(self, body):
        """Create the event, or accept that it already exists. Returns True if created."""
        status, data = self._post("/events/add", body)
        if status == 200:
            return True
        if status == 404 and "already exists" in str(data.get("message", "")):
            return False
        raise PublishError(f"events/add: HTTP {status}: {data.get('message')}")

    def add_attributes(self, ev_uuid, attributes):
        """Add attributes in one call. Returns (added, duplicates, rejected).

        MISP answers 200 when at least one attribute was saved and 403 when none
        was, listing the errors per attribute. Duplicates are expected (re-sends)
        and count as done. Any other per-attribute error means MISP refuses that
        value, which retrying will not change, so it is reported and skipped.
        """
        status, data = self._post(f"/attributes/add/{ev_uuid}", attributes)
        errors = data.get("errors") or {}
        if errors and not all(k.startswith("attribute_") for k in errors):
            # a single attribute reports its errors flat, not keyed by index
            errors = {"attribute_0": errors} if len(attributes) == 1 else None
        if status not in (200, 403) or errors is None or (status == 403 and not errors):
            raise PublishError(f"attributes/add: HTTP {status}: {data.get('message')}")

        duplicates, rejected = 0, []
        for key, fields in errors.items():
            messages = {m for msgs in fields.values()
                        for m in (msgs if isinstance(msgs, list) else [msgs])}
            if messages and messages <= DUPLICATE_ERRORS:
                duplicates += 1
            else:
                attr = attributes[int(key.split("_", 1)[1])]
                rejected.append({"type": attr["type"], "value": attr["value"],
                                 "errors": sorted(messages)})
        return len(attributes) - duplicates - len(rejected), duplicates, rejected


# ----------------------------------------------------------------- MongoDB

class Store:
    """ingest_events is read; publisher_state holds the watermark and last run;
    publisher_runs keeps one record per pass for 30 days, which is how the daily
    report tells how long MISP was not receiving."""

    def __init__(self, db):
        self.events = db["ingest_events"]
        self.state = db["publisher_state"]
        self._db = db

    def ensure_indexes(self):
        self._db["publisher_runs"].create_index("at", expireAfterSeconds=30 * 86400)

    def record_pass(self, ok, now, error=None):
        self._db["publisher_runs"].insert_one({"at": now, "ok": ok, **({"error": str(error)[:300]} if error else {})})

    def watermark(self, backfill_hours, now):
        doc = self.state.find_one({"_id": STATE_ID}) or {}
        # first run: start a bounded time back rather than at the beginning, so
        # switching MISP on does not push the whole history into OpenCTI at once
        return doc.get("last_id") or ObjectId.from_datetime(now - timedelta(hours=backfill_hours))

    def pending(self, since, limit):
        return list(self.events.find({"data_type": "IOC", "_id": {"$gt": since}})
                    .sort("_id", 1).limit(limit))

    def advance(self, last_id, summary):
        # $max keeps the watermark from moving back if two passes overlap
        self.state.update_one({"_id": STATE_ID}, {
            "$max": {"last_id": last_id},
            "$set": {"last_run": summary, "last_error": None},
            "$inc": {"published": summary["added"]}}, upsert=True)

    def failed(self, error, now):
        self.state.update_one({"_id": STATE_ID}, {"$set": {
            "last_error": {"at": now.isoformat(), "error": str(error)}}}, upsert=True)


# ----------------------------------------------------------------- publish

def publish_once(store, misp, *, backfill_hours=1, batch=2000, now=None):
    """One pass: every IOC event after the watermark, grouped into MISP events.

    PublishError propagates and leaves the watermark where it was, so the same
    events are sent again next time; groups already sent come back as duplicates.
    """
    now = now or datetime.now(timezone.utc)
    since = store.watermark(backfill_hours, now)
    pending = store.pending(since, batch)
    summary = {"at": now.isoformat(), "pending": len(pending), "events_created": 0,
               "added": 0, "duplicates": 0, "rejected": 0, "rejects": []}

    groups = {}
    for doc in pending:
        if doc.get("raw_data", {}).get("ioc_type") not in TYPES:
            summary["rejected"] += 1
            summary["rejects"].append({"event_id": doc.get("event_id"),
                                       "errors": ["unsupported ioc_type"]})
            continue
        groups.setdefault((doc["source"], collection_day(doc)), []).append(doc)

    for (source, day), docs in sorted(groups.items()):
        ev_uuid = event_uuid(source, day)
        summary["events_created"] += misp.ensure_event(event(ev_uuid, source, day))
        added, duplicates, rejected = misp.add_attributes(
            ev_uuid, [attribute(d, ev_uuid) for d in docs])
        summary["added"] += added
        summary["duplicates"] += duplicates
        summary["rejected"] += len(rejected)
        summary["rejects"] = (summary["rejects"] + rejected)[:MAX_REJECTS_KEPT]

    # with nothing pending the start point is still saved, so the first-run
    # backfill window does not slide forward on every pass
    store.advance(pending[-1]["_id"] if pending else since, summary)
    return summary


# ------------------------------------------------------------------ runner

def main(argv=None):
    ap = argparse.ArgumentParser(prog="misp.publisher")
    ap.add_argument("--once", action="store_true", help="one pass, then exit")
    args = ap.parse_args(argv)

    env = os.environ
    misp = Misp(env.get("MISP_URL", "https://misp-core"), env["MISP_KEY"],
                verify_tls=env.get("MISP_VERIFY_TLS", "true").lower() not in ("0", "false", "no"))
    store = Store(MongoClient(env["MONGO_URI"], serverSelectionTimeoutMS=5000)[
        NAMES["mongo_db"]])
    interval = int(env.get("MISP_PUBLISH_INTERVAL_SECONDS", "300"))
    backfill = float(env.get("MISP_PUBLISH_BACKFILL_HOURS", "1"))
    batch = int(env.get("MISP_PUBLISH_BATCH", "2000"))
    try:
        store.ensure_indexes()
    except PyMongoError as e:
        log.warning("publisher_runs index not created: %s", e)

    while True:
        ok = True
        try:
            s = publish_once(store, misp, backfill_hours=backfill, batch=batch)
            store.record_pass(True, datetime.now(timezone.utc))
            log.info("pending=%d added=%d duplicates=%d rejected=%d events_created=%d",
                     s["pending"], s["added"], s["duplicates"], s["rejected"], s["events_created"])
            for r in s["rejects"][:3]:
                log.warning("rejected: %s", r)
        except (PublishError, PyMongoError) as e:
            ok = False
            log.warning("nothing published, will retry: %s", e)
            try:
                store.failed(e, datetime.now(timezone.utc))
                store.record_pass(False, datetime.now(timezone.utc), e)
            except PyMongoError:
                pass                    # MongoDB itself is what failed
        if args.once:
            return 0 if ok else 1
        time.sleep(interval)


if __name__ == "__main__":
    sys.exit(main())
