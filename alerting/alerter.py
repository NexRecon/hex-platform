"""Alerter: watches what the pipeline stored and writes ti-alerts.

  python -m alerting.alerter            # a pass every ALERT_INTERVAL_SECONDS
  python -m alerting.alerter --once     # one pass, then exit

Alerts are stored in `ti-alerts` and shown on the Kibana "TI Lab · Alerts"
dashboard. New alerts can also go to Telegram, Slack and email, each switched on
and given its own severity threshold in the environment (alerting/notify.py).

Rules
-----
watchlist          the IOC's threat context matches a watched threat
critical-ioc       severity critical with confidence >= ALERT_CRITICAL_MIN_CONFIDENCE
known-indicator    the IOC equals an indicator in the reference intel set (ti-indicators)
telegram-ioc       an indicator posted in a Telegram group or channel the bot collects from
collector-failure  a collector pass failed, or partly failed
dead-letter        the pipeline refused to store something

Every alert has a deterministic id (rule + what triggered it) and is written
with op_type=create, so it is raised once. A NiFi re-read after a redeploy, or a
pass repeated after an outage, finds it already there and leaves it alone,
status included.

Each source keeps its own watermark in MongoDB `alerter_state`, and a source
that fails (MinIO down, say) does not hold back the others.
"""
import argparse
import json
import logging
import os
import sys
import time
import uuid
from datetime import datetime, timedelta, timezone

import requests
import urllib3
from bson import ObjectId
from minio import Minio
from minio.error import S3Error
from pymongo import MongoClient
from pymongo.errors import PyMongoError

from alerting import notify as notify_mod
from alerting import report as report_mod
from ingestion import datamode

logging.basicConfig(level=os.environ.get("LOG_LEVEL", "INFO"),
                    format="%(asctime)s [%(levelname)s] %(message)s")
log = logging.getLogger("alerting")

# Namespace for alert ids. Fixed forever: changing it re-raises every alert.
NS_ALERT = uuid.UUID("5d0c3a7e-8b21-5f44-9e6a-2c7b1f0d9a13")
STATE_ID = "alerter"
NAMES = datamode.stores()          # lab or real data: never the same stores
ALERT_INDEX = NAMES["alerts_index"]
REFERENCE_INDEX = NAMES["reference_index"]
RAW_BUCKET = NAMES["raw_bucket"]
LAB = NAMES["mode"] == "lab"
DEAD_LETTER_PREFIX = "dead-letter/"
CONTEXT_FIELDS = ("threat_actor", "malware", "campaign")
MAX_REJECTS_KEPT = 20


class AlertError(Exception):
    """A source or Elasticsearch could not be used this pass; its watermark stays."""


def alert_id(rule, key):
    return str(uuid.uuid5(NS_ALERT, f"{rule}|{key}"))


def _text(value):
    return value.strip() if isinstance(value, str) and value.strip() else None


def _int(value):
    try:
        return int(value)
    except (TypeError, ValueError):
        return None


# ------------------------------------------------------------------ rules

def parse_watchlist(text):
    """'A+B, C' -> [('A', 'B'), ('C',)]. An entry matches when all its names do.
    Empty (the default) means no watchlist alerts."""
    return [tuple(n.strip() for n in entry.split("+") if n.strip())
            for entry in (text or "").split(",") if entry.strip()]


def canonical_value(doc):
    # the canonical value, computed once in ingestion/envelope.py
    return doc["dedup_key"].split("|", 2)[2]


def ioc_alert(rule, severity, doc, message, created_at):
    raw = doc.get("raw_data", {})
    return {
        "alert_id": alert_id(rule, doc["event_id"]),
        "rule": rule, "severity": severity, "message": message,
        "matched_ioc": canonical_value(doc), "ioc_type": raw.get("ioc_type"),
        "source": doc.get("source"), "collector": doc.get("collector"),
        "event_id": doc["event_id"],
        "threat_actor": _text(raw.get("threat_actor")), "malware": _text(raw.get("malware")),
        "status": "open", "created_at": created_at,
        "tags": [t for t in raw.get("tags") or [] if isinstance(t, str)], "lab": LAB,
    }


def ioc_alerts(doc, *, watchlist, min_confidence, known, created_at):
    """The alerts one IOC event raises; one per rule it matches."""
    raw = doc.get("raw_data", {})
    value, ioc_type = canonical_value(doc), raw.get("ioc_type")
    where = f"{ioc_type} {value} from {doc.get('source')}"
    alerts = []

    names = {n for n in (_text(raw.get(f)) for f in CONTEXT_FIELDS) if n}
    for entry in watchlist:
        if set(entry) <= names:
            alerts.append(ioc_alert("watchlist", "high", doc,
                                    f"watched threat {' + '.join(entry)}: {where}", created_at))
            break                                    # one watchlist alert per IOC

    confidence = _int(raw.get("confidence"))
    if (str(raw.get("severity", "")).lower() == "critical"
            and confidence is not None and confidence >= min_confidence):
        alerts.append(ioc_alert("critical-ioc", "critical", doc,
                                f"critical indicator, confidence {confidence}: {where}", created_at))

    ref = known.get(value)
    if ref:
        context = " / ".join(x for x in (ref.get("threat_actor"), ref.get("malware"),
                                         ref.get("campaign")) if x)
        alerts.append(ioc_alert("known-indicator", "high", doc,
                                f"matches a known indicator ({context or 'no context'}, "
                                f"reference source {ref.get('source')}): {where}", created_at))

    # every indicator from a Telegram group or channel: those chats are chosen by
    # hand, so anything posted there is worth a look
    if doc.get("collector") == "telegram":
        chat = _text(raw.get("context_title")) or str(doc.get("source", "")).split(":", 1)[-1]
        link = raw.get("source_ref")
        alerts.append(ioc_alert("telegram-ioc", "high", doc,
                                f"indicator posted in Telegram ({chat}): {where}"
                                + (f" - {link}" if link else ""), created_at))
    return alerts


def run_alert(run, created_at):
    """A collector pass that did not fully work, from collector_runs."""
    status = run.get("status")
    if status not in ("failed", "partial"):
        return None
    errors = run.get("source_errors") or []
    detail = run.get("error") or ""
    if errors:
        detail += f" - first: {errors[0].get('source')}: {errors[0].get('error')}"
    return {
        "alert_id": alert_id("collector-failure", str(run["_id"])),
        "rule": "collector-failure", "severity": "medium" if status == "failed" else "low",
        "message": f"collector {run.get('collector')} {status}: {detail}"[:1000],
        "matched_ioc": None, "ioc_type": None,
        "source": run.get("collector"), "collector": run.get("collector"), "event_id": None,
        "threat_actor": None, "malware": None,
        "status": "open", "created_at": created_at, "tags": [], "lab": LAB,
    }


def dead_letter_alert(key, body, created_at):
    """One alert per dead-letter object, keyed so a NiFi re-read cannot repeat it.

    NiFi names its dead letters after the event, under the day it wrote them;
    keying on the event rather than the path keeps a re-read on a later day
    from raising the same alert again.
    """
    base = {"matched_ioc": None, "ioc_type": None, "source": None, "collector": None,
            "event_id": None, "threat_actor": None, "malware": None,
            "status": "open", "created_at": created_at, "tags": [], "lab": LAB,
            "rule": "dead-letter"}
    name = key.rsplit("/", 1)[-1].removesuffix(".json")

    if key.startswith(DEAD_LETTER_PREFIX + "nifi/") and "observable_id" in body:
        # step 9: Elasticsearch refused the built document; MongoDB still has it
        return {**base, "alert_id": alert_id("dead-letter", f"nifi-es|{name}"), "severity": "high",
                "message": f"Elasticsearch rejected {body.get('type')} {body.get('value')} from "
                           f"{body.get('source')}: stored in MongoDB but not searchable ({key})",
                "matched_ioc": body.get("value"), "ioc_type": body.get("type"),
                "source": body.get("source"), "event_id": body.get("observable_id")}

    if key.startswith(DEAD_LETTER_PREFIX + "nifi/") and "raw_data" in body:
        raw = body.get("raw_data") or {}
        what = f"{raw.get('ioc_type')} {raw.get('value')}" if body.get("data_type") == "IOC" \
            else body.get("data_type")
        return {**base, "alert_id": alert_id("dead-letter", f"nifi|{name}"), "severity": "medium",
                "message": f"NiFi did not store {what} from {body.get('source')} "
                           f"(refused by the data gate, or a step failed) ({key})",
                "matched_ioc": raw.get("value") if body.get("data_type") == "IOC" else None,
                "ioc_type": raw.get("ioc_type"), "source": body.get("source"),
                "collector": body.get("collector"), "event_id": body.get("event_id")}

    if body.get("stage") == "gateway":
        items = body.get("items") or [{}]
        first = items[0]
        return {**base, "alert_id": alert_id("dead-letter", key), "severity": "medium",
                "message": f"gateway rejected {len(items)} malformed record(s) from "
                           f"{first.get('collector')} / {first.get('source')}: "
                           f"{first.get('reason')} ({key})",
                "source": first.get("source"), "collector": first.get("collector")}

    return {**base, "alert_id": alert_id("dead-letter", key), "severity": "medium",
            "message": f"unrecognised dead letter ({key})"}


# ----------------------------------------------------------------- stores

class Store:
    """MongoDB: the events and runs to read, and this component's watermarks."""

    def __init__(self, db):
        self.events = db["ingest_events"]
        self.runs = db["collector_runs"]
        self.state = db["alerter_state"]

    def watermark(self, field, default):
        return (self.state.find_one({"_id": STATE_ID}) or {}).get(field) or default

    def advance(self, field, value):
        # $max: two overlapping passes can never move a watermark back
        self.state.update_one({"_id": STATE_ID}, {"$max": {field: value}}, upsert=True)

    def pending_iocs(self, since, limit):
        return list(self.events.find({"data_type": "IOC", "_id": {"$gt": since}})
                    .sort("_id", 1).limit(limit))

    def pending_runs(self, since, limit):
        return list(self.runs.find({"_id": {"$gt": since}}).sort("_id", 1).limit(limit))

    def record(self, summary):
        update = {"$set": {"last_pass": summary}}
        if summary["created"]:                       # MongoDB refuses an empty $inc
            update["$inc"] = {f"raised.{rule}": n for rule, n in summary["created"].items()}
        self.state.update_one({"_id": STATE_ID}, update, upsert=True)


class Elastic:
    def __init__(self, url, user, password, timeout=60):
        self.url = url.rstrip("/")
        self.timeout = timeout
        self.session = requests.Session()
        self.session.auth = (user, password)

    def _call(self, method, path, **kwargs):
        try:
            return self.session.request(method, self.url + path, timeout=self.timeout, **kwargs)
        except requests.RequestException as e:
            raise AlertError(f"{path}: {type(e).__name__}: {e}") from None

    def known_indicators(self, values):
        """The reference-set documents for these values, by value."""
        if not values:
            return {}
        resp = self._call("POST", f"/{REFERENCE_INDEX}/_search", json={
            "size": len(values), "query": {"terms": {"value_normalized": sorted(values)}},
            "_source": ["value_normalized", "threat_actor", "malware", "campaign", "source"]})
        if resp.status_code == 404:
            return {}                   # no reference set loaded (seed_data.ps1 never ran)
        if resp.status_code != 200:
            raise AlertError(f"{REFERENCE_INDEX}/_search: HTTP {resp.status_code}")
        return {h["_source"]["value_normalized"]: h["_source"] for h in resp.json()["hits"]["hits"]}

    def create(self, alerts):
        """Write alerts that do not exist yet. Returns (created, duplicates, rejected)."""
        if not alerts:
            return [], 0, []
        body = "".join(json.dumps({"create": {"_index": ALERT_INDEX, "_id": a["alert_id"]}}) + "\n"
                       + json.dumps(a) + "\n" for a in alerts)
        resp = self._call("POST", "/_bulk", data=body.encode(),
                          headers={"Content-Type": "application/x-ndjson"})
        if resp.status_code != 200:
            raise AlertError(f"_bulk: HTTP {resp.status_code}")
        created, duplicates, rejected = [], 0, []
        for alert, item in zip(alerts, resp.json()["items"]):
            result = item["create"]
            if result["status"] == 201:
                created.append(alert)
            elif result["status"] == 409:
                duplicates += 1             # raised before; left as it is
            else:
                # a document the index refuses is a bug here, not a transient
                # failure: report it rather than retry it forever
                rejected.append({"alert_id": alert["alert_id"], "rule": alert["rule"],
                                 "error": (result.get("error") or {}).get("reason")})
        return created, duplicates, rejected


# ------------------------------------------------------------------- pass

def run_pass(store, es, minio, *, watchlist, min_confidence, backfill_hours=1, batch=2000,
             now=None, notifiers=()):
    """One pass over the three sources. Returns the summary also kept in alerter_state."""
    now = now or datetime.now(timezone.utc)
    created_at = now.isoformat()
    first_run = ObjectId.from_datetime(now - timedelta(hours=backfill_hours))
    summary = {"at": created_at, "created": {}, "duplicates": 0, "rejected": 0,
               "rejects": [], "errors": {}}
    new_alerts = []

    def write(alerts):
        created, duplicates, rejected = es.create(alerts)
        new_alerts.extend(created)
        for a in created:
            summary["created"][a["rule"]] = summary["created"].get(a["rule"], 0) + 1
            log.warning("ALERT %-17s %-8s %s", a["rule"], a["severity"], a["message"])
        summary["duplicates"] += duplicates
        summary["rejected"] += len(rejected)
        summary["rejects"] = (summary["rejects"] + rejected)[:MAX_REJECTS_KEPT]

    # -- IOCs: first time the platform stored each one (NiFi upserts, so a
    #    re-read or a later sighting creates no new _id)
    try:
        pending = store.pending_iocs(store.watermark("ioc_last_id", first_run), batch)
        known = es.known_indicators({canonical_value(d) for d in pending})
        write([a for d in pending for a in ioc_alerts(
            d, watchlist=watchlist, min_confidence=min_confidence, known=known,
            created_at=created_at)])
        if pending:
            store.advance("ioc_last_id", pending[-1]["_id"])
    except (AlertError, PyMongoError) as e:
        summary["errors"]["iocs"] = str(e)

    # -- collector passes
    try:
        runs = store.pending_runs(store.watermark("run_last_id", first_run), batch)
        write([a for a in (run_alert(r, created_at) for r in runs) if a])
        if runs:
            store.advance("run_last_id", runs[-1]["_id"])
    except (AlertError, PyMongoError) as e:
        summary["errors"]["collector_runs"] = str(e)

    # -- dead letters, by the time MinIO last wrote them
    try:
        since = datetime.fromisoformat(store.watermark(
            "dead_letter_since", (now - timedelta(hours=backfill_hours)).isoformat()))
        fresh = sorted((o for o in minio.list_objects(RAW_BUCKET, prefix=DEAD_LETTER_PREFIX,
                                                      recursive=True)
                        if o.last_modified > since), key=lambda o: o.last_modified)
        alerts = []
        for obj in fresh[:batch]:
            resp = minio.get_object(RAW_BUCKET, obj.object_name)
            try:
                body = json.loads(resp.read())
            except ValueError:
                body = {}
            finally:
                resp.close()
                resp.release_conn()
            alerts.append(dead_letter_alert(obj.object_name, body if isinstance(body, dict) else {},
                                            created_at))
        write(alerts)
        if fresh:
            store.advance("dead_letter_since", fresh[:batch][-1].last_modified.isoformat())
    except (AlertError, PyMongoError, S3Error, OSError, urllib3.exceptions.HTTPError) as e:
        # MinIO being down surfaces as urllib3's own errors, not OSError
        summary["errors"]["dead_letters"] = str(e)

    if new_alerts:
        for notifier in notifiers:         # one channel failing does not stop the others
            try:
                summary.setdefault("notified", {})[notifier.channel] = notifier.send(new_alerts)
            except notify_mod.NotifyError as e:
                summary["errors"][notifier.channel] = str(e)

    store.record(summary)
    return summary


# ----------------------------------------------------------------- runner

def main(argv=None):
    ap = argparse.ArgumentParser(prog="alerting.alerter")
    ap.add_argument("--once", action="store_true", help="one pass, then exit")
    ap.add_argument("--report", action="store_true",
                    help="send the daily report now (last 24 hours), then exit")
    args = ap.parse_args(argv)

    env = os.environ
    db = MongoClient(env["MONGO_URI"], serverSelectionTimeoutMS=5000)[NAMES["mongo_db"]]
    store = Store(db)
    es = Elastic(env.get("ES_URL", "http://elasticsearch:9200"), env["ES_USER"], env["ES_PASSWORD"])
    minio = Minio(env.get("MINIO_ENDPOINT", "minio:9000"), access_key=env["MINIO_ROOT_USER"],
                  secret_key=env["MINIO_ROOT_PASSWORD"], secure=False)
    options = dict(watchlist=parse_watchlist(env.get("ALERT_WATCHLIST", "")),
                   min_confidence=int(env.get("ALERT_CRITICAL_MIN_CONFIDENCE", "90")),
                   backfill_hours=float(env.get("ALERT_BACKFILL_HOURS", "1")),
                   batch=int(env.get("ALERT_BATCH", "2000")))
    options["notifiers"] = notify_mod.from_env(env)
    interval = int(env.get("ALERT_INTERVAL_SECONDS", "60"))
    report_hour = int(env.get("ALERT_DAILY_REPORT_HOUR", "6"))          # UTC
    utc_offset = float(env.get("ALERT_REPORT_UTC_OFFSET", "3"))

    def daily_report(late=False):
        now = datetime.now(timezone.utc)
        facts = report_mod.gather(db, minio, es, bucket=RAW_BUCKET, alerts_index=ALERT_INDEX, now=now)
        return report_mod.send(options["notifiers"],
                               report_mod.render(facts, utc_offset_hours=utc_offset, late=late))

    if args.report:
        if not options["notifiers"]:
            log.warning("no delivery channel is on: nothing to send the report to")
            return 1
        return 1 if daily_report() else 0
    log.info("watchlist=%s min_confidence=%d delivery=%s", options["watchlist"],
             options["min_confidence"],
             ",".join(n.channel for n in options["notifiers"]) or "off")

    while True:
        try:
            s = run_pass(store, es, minio, **options)
            if s["created"] or s["errors"] or s["rejected"]:
                log.info("created=%s duplicates=%d rejected=%d errors=%s",
                         s["created"], s["duplicates"], s["rejected"], s["errors"])
        except PyMongoError as e:
            s = {"errors": {"state": str(e)}}      # the watermarks themselves are unreachable
            log.warning("pass skipped, will retry: %s", e)
        if args.once:
            return 1 if s["errors"] else 0
        if options["notifiers"]:
            try:
                state = db.alerter_state.find_one({"_id": STATE_ID})
                send_now, late = report_mod.due(state, datetime.now(timezone.utc), report_hour)
                if send_now and not daily_report(late):
                    db.alerter_state.update_one(
                        {"_id": STATE_ID},
                        {"$set": {report_mod.STATE_FIELD: datetime.now(timezone.utc).strftime("%Y-%m-%d")}},
                        upsert=True)
                    log.info("daily report sent%s", " (late)" if late else "")
            except (PyMongoError, AlertError, S3Error, OSError, urllib3.exceptions.HTTPError) as e:
                log.warning("daily report not built, will retry next pass: %s", e)
        time.sleep(interval)


if __name__ == "__main__":
    sys.exit(main())
