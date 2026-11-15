#!/usr/bin/env python3
"""Recover the notification run id for accounts ingested before it was stored.

    python tools/backfill_run_ids.py            # what could be recovered. Writes nothing.
    python tools/backfill_run_ids.py --apply    # write meta.notification_run_id

SPENDS NOTHING. `notification_runs` and `run_items` are both free calls - the
client says so in as many words - and this tool makes no other kind.

WHAT IT IS FOR
--------------
Measured: 56 credential records, 1 of which can be unlocked. The other 55
carry no notification run id, and without it the watcher cannot unlock them at
all: unlocking is scoped to a run plus a search term, and there is no
unlock-by-id.

The collector is not the problem any more. Ingest dates settle it:

    without a run id : 2026-09-22 .. 2026-09-27
    with one         : 2026-10-05

No overlap, so the field has been written correctly since. These are records
from before the fix, stranded by it.

WHAT IT CANNOT RECOVER, AND WHY
-------------------------------
The 55 are not one group, and saying "backfill the 55" would have been wrong:

  * 8 came from AHMIA, a dark-web search collector. They were never LeakRadar
    records, carry no LeakRadar id, and no number of points can unlock them.
  * some are BREACH records - the example seen carried `breach: Collection #1`,
    a public combolist - which arrive from a different endpoint that has no
    notification run at all.
  * the rest are LeakRadar notification records whose run id was simply not
    stored, and those are the ones a run listing can match back.

A run is also not kept forever. Whatever no longer appears in any listed run
cannot be recovered here either. The tool reports each of these separately
rather than printing one number that hides four different situations.

IT ONLY EVER ADDS ONE FIELD
---------------------------
`meta.notification_run_id`, and only on records that have none. Nothing else
is touched, no record is created or removed, and an event that already has a
run id is left exactly as it is.
"""

from __future__ import annotations

import argparse
import os
import sys
from collections import Counter

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from leakradar.client import LeakRadarClient, LeakRadarError  # noqa: E402

CREDENTIAL_TYPES = ("credential_pair", "credential_no_password", "session_token")


def leak_id_of(item: dict) -> str:
    for key in ("id", "leak_id", "leakradar_id", "_id"):
        value = item.get(key)
        if value not in (None, ""):
            return str(value)
    return ""


def stranded(events_col) -> list[dict]:
    """Credential records with no usable notification run id."""
    rows = []
    for event in events_col.find(
            {"assessment.information_type": {"$in": list(CREDENTIAL_TYPES)}},
            {"id": 1, "meta": 1, "source": 1, "title": 1, "ingested_at": 1}):
        meta = event.get("meta") or {}
        if str(meta.get("notification_run_id") or ""):
            continue
        rows.append(event)
    return rows


def classify(rows) -> dict[str, list]:
    """Split by WHY a record has no run id. Four situations, not one number."""
    groups = {"other_source": [], "breach_record": [], "no_leak_id": [], "recoverable": []}
    for event in rows:
        meta = event.get("meta") or {}
        if str(event.get("source") or "") != "leakradar":
            groups["other_source"].append(event)
        elif meta.get("breach"):
            groups["breach_record"].append(event)
        elif not str(meta.get("leakradar_id") or ""):
            groups["no_leak_id"].append(event)
        else:
            groups["recoverable"].append(event)
    return groups


def run_index(client, runs_limit, items_limit, log=print) -> dict[str, str]:
    """leak id -> run id, built from free listings only."""
    index = {}
    try:
        runs = client.notification_runs(limit=runs_limit)
    except LeakRadarError as exc:
        log(f"  could not list notification runs: {exc}")
        return index
    log(f"  notification runs listed: {len(runs)}")
    for run in runs:
        run_id = str(run.get("id") or run.get("run_id") or "")
        if not run_id:
            continue
        try:
            items = client.run_items(run_id, limit=items_limit)
        except LeakRadarError as exc:
            log(f"  run {run_id}: could not list items ({exc})")
            continue
        for item in items:
            leak_id = leak_id_of(item)
            if leak_id:
                index.setdefault(leak_id, run_id)
    return index


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__,
                                     formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--apply", action="store_true", help="write the recovered ids")
    parser.add_argument("--runs", type=int, default=100, help="how many runs to list")
    parser.add_argument("--items", type=int, default=500, help="items per run")
    args = parser.parse_args()

    from pymongo import MongoClient
    db = MongoClient(os.environ["MONGO_URI"])[os.environ.get("MONGO_DB", "osint")]
    events_col = db.events

    rows = stranded(events_col)
    print(f"\ncredential records with no notification run id: {len(rows)}")
    if not rows:
        print("  nothing to recover.\n")
        return 0

    groups = classify(rows)
    print(f"  from another collector entirely : {len(groups['other_source'])}"
          f"  {dict(Counter(e.get('source') for e in groups['other_source']))}")
    print(f"  breach records, no run exists   : {len(groups['breach_record'])}")
    print(f"  no LeakRadar id to match on     : {len(groups['no_leak_id'])}")
    print(f"  possibly recoverable            : {len(groups['recoverable'])}")

    if groups["other_source"] or groups["breach_record"]:
        print("\n  Those two groups can never be unlocked with points. They are not")
        print("  LeakRadar notification records. Rotate those accounts instead -")
        print("  invalidating a password does not require knowing it.")

    if not groups["recoverable"]:
        print("\n  Nothing is recoverable from a run listing.\n")
        return 0

    token = os.environ.get("LEAKRADAR_TOKEN", "")
    if not token:
        print("\n  LEAKRADAR_TOKEN is not set; cannot list runs.\n")
        return 2

    # dry_run=True is belt-and-braces: nothing here calls a billing endpoint,
    # and if a future edit did, it would be refused rather than charged.
    client = LeakRadarClient(token=token, dry_run=True)
    print("\nbuilding the index from free listings...")
    index = run_index(client, args.runs, args.items)
    print(f"  leak ids seen across those runs: {len(index)}")

    matched, unmatched = [], []
    for event in groups["recoverable"]:
        leak_id = str((event.get("meta") or {}).get("leakradar_id") or "")
        run_id = index.get(leak_id)
        (matched if run_id else unmatched).append((event, run_id))

    print(f"\n  matched to a run   : {len(matched)}")
    print(f"  no longer in any run: {len(unmatched)}")
    if unmatched:
        print("    (a run is not kept forever; these cannot be recovered this way)")

    for event, run_id in matched[:10]:
        print(f"    {str(event.get('title',''))[:58]:60} -> run {run_id}")
    if len(matched) > 10:
        print(f"    ... and {len(matched) - 10} more")

    if not args.apply:
        print("\n  Nothing was written. Add --apply to set meta.notification_run_id")
        print("  on the matched records. No other field is touched.\n")
        return 0

    written = 0
    for event, run_id in matched:
        result = events_col.update_one(
            {"id": event["id"], "meta.notification_run_id": {"$in": [None, ""]}},
            {"$set": {"meta.notification_run_id": run_id}})
        written += result.modified_count
    print(f"\n  written: {written}")
    print("  Re-run tools/unlock_plan.py - these accounts are now unlockable.\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
