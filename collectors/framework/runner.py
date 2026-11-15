"""Runs every enabled collector on its own interval and hands output to ingestion.

  python -m collectors.framework.runner            # loop
  python -m collectors.framework.runner --once     # one pass, then exit
  python -m collectors.framework.runner --list     # show what is enabled
  python -m collectors.framework.runner --only rss --once

One collector failing never stops another: each pass catches per-collector
errors, records them, and continues.
"""
import argparse
import logging
import os
import sys
import time
from datetime import datetime, timezone

from ingestion import Gateway

from .base import CollectorError
from .registry import all_collectors, enabled_collectors
from .safety import EgressBlocked, redact_record

logging.basicConfig(level=os.environ.get("LOG_LEVEL", "INFO"),
                    format="%(asctime)s [%(levelname)s] %(message)s")
log = logging.getLogger("collector.runner")


def run_one(gw, collector):
    """Collect from one source and deliver it. Returns the run record."""
    started = datetime.now(timezone.utc)
    run = {"collector": collector.name, "data_type": collector.data_type,
           "started_at": started.isoformat(), "origin": None,
           "collected": 0, "accepted": 0, "rejected": 0, "batches": 0,
           "status": "ok", "error": None}
    collector.source_errors = []
    try:
        records = collector.fetch()
        # after fetch: a collector may only know its origin once it has looked
        # (mock reports files vs generator)
        run["origin"] = collector.origin()
    except (CollectorError, EgressBlocked) as e:
        run.update(status="failed", error=f"{type(e).__name__}: {e}",
                   finished_at=datetime.now(timezone.utc).isoformat())
        log.error("%s: %s", collector.name, e)
        return run
    except Exception as e:                         # noqa: BLE001
        run.update(status="failed", error=f"{type(e).__name__}: {e}",
                   finished_at=datetime.now(timezone.utc).isoformat())
        log.exception("%s: unexpected failure", collector.name)
        return run

    # redaction happens before anything is written, not after
    records = [redact_record(r) for r in records]
    run["collected"] = len(records)

    storage_records = collector.prepare_for_storage(records)
    by_source = {}
    for record in storage_records:
        by_source.setdefault(collector.source_for(record), []).append(record)

    emissions = [(collector.data_type, by_source)]
    for data_type, derived in collector.derive(records):
        grouped = {}
        for record in derived:
            grouped.setdefault(collector.source_for(record), []).append(record)
        emissions.append((data_type, grouped))
        run.setdefault("derived", {})[data_type] = len(derived)

    for data_type, grouped in emissions:
        for source, items in sorted(grouped.items()):
            report = gw.emit(items, collector=collector.name, source=source,
                             data_type=data_type,
                             collection_timestamp=started.isoformat(),
                             source_ref=collector.origin())
            run["accepted"] += report["accepted"]
            run["rejected"] += report["rejected"]
            run["batches"] += len(report["batches"])

    if collector.source_errors:
        run["source_errors"] = collector.source_errors
        run["status"] = "partial" if run["collected"] else "failed"
        run["error"] = f"{len(collector.source_errors)} source(s) failed"

    log.info("%-10s collected=%d accepted=%d rejected=%d batches=%d status=%s",
             collector.name, run["collected"], run["accepted"],
             run["rejected"], run["batches"], run["status"])
    run["finished_at"] = datetime.now(timezone.utc).isoformat()
    return run


def record_run(gw, run):
    coll = gw._mongo_coll("collector_runs")
    if coll is not None:
        coll.insert_one(dict(run))


def main(argv=None):
    ap = argparse.ArgumentParser(prog="collectors.framework.runner")
    ap.add_argument("--once", action="store_true", help="one pass, then exit")
    ap.add_argument("--list", action="store_true", help="show collectors and their state")
    ap.add_argument("--only", help="run just this collector, ignoring its enabled flag")
    args = ap.parse_args(argv)

    if args.list:
        for c in all_collectors():
            state = "ENABLED " if c.enabled else "disabled"
            print(f"  {state}  {c.name:9} {c.data_type:13} {c.description}")
        return 0

    gw = Gateway()
    if args.only:
        chosen = [c for c in all_collectors() if c.name == args.only]
        if not chosen:
            print(f"unknown collector: {args.only}", file=sys.stderr)
            return 1
    else:
        chosen = enabled_collectors()
        if not chosen:
            log.warning("no collectors enabled - set COLLECTOR_<NAME>_ENABLED=true "
                        "(every source ships disabled per docs/security.md)")

    next_due = {c.name: 0.0 for c in chosen}
    while True:
        gw.flush_spool()
        now = time.monotonic()
        for c in chosen:
            if now < next_due[c.name]:
                continue
            record_run(gw, run_one(gw, c))
            next_due[c.name] = time.monotonic() + c.interval
        if args.once:
            return 0
        time.sleep(min([c.interval for c in chosen] + [60]))


if __name__ == "__main__":
    sys.exit(main())
