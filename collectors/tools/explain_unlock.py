#!/usr/bin/env python3
"""Show EXACTLY what an unlock would send and cost. Sends nothing, spends nothing.

    docker exec osint-lab-leakradar-approval-1 python tools/explain_unlock.py --pending
    docker exec osint-lab-leakradar-approval-1 python tools/explain_unlock.py --event <event-id>
    docker exec osint-lab-leakradar-approval-1 python tools/explain_unlock.py --run 204997

WHY A POINT NEEDS THIS FIRST
----------------------------
A point is real money and the spend cannot be undone. Everything else in this
platform can be re-run; this cannot. So before any approval is acted on, the
operator should be able to read the request itself -- the run, the search term,
`max`, and how precisely that term aims -- rather than trusting that the code
does the right thing.

It also answers the question that decides whether an unlock is worth it at all.
LeakRadar has no unlock-by-id: unlocking is scoped to a RUN and narrowed with a
`search` filter. For a credential record the account name identifies it exactly.
For a `raw_files` hit there IS no account -- the hit is a line inside a file --
so the only available term is the monitored asset, which the other hits in the
same file match too. One point then buys ONE of them, and not necessarily the
one on the report. That is a fact about the provider's API, not a bug we can
fix, and it has to be visible before the money moves rather than after.

This reads MongoDB and LeakRadar's free endpoints only. It never calls unlock.
"""

from __future__ import annotations

import argparse
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from leakradar.approval_watcher import (  # noqa: E402
    APPROVED_LABEL,
    DEFAULT_LEDGER,
    ApprovalWatcher,
    external_refs,
    SpendLedger,
)
from leakradar.client import LeakRadarClient, LeakRadarError  # noqa: E402

AIM = {
    "record": ("EXACT", "the term identifies this one record; the approval buys it"),
    "asset":  ("BROAD", "the term is your monitored asset -- other hits in this run match "
                        "it too, so one point buys ONE of them, maybe not this one"),
    "none":   ("NONE",  "no usable term; the unlock is REFUSED rather than buying a "
                        "record nobody chose"),
}


def events_collection():
    from pymongo import MongoClient

    mongo = MongoClient(os.getenv("MONGO_URI", "mongodb://mongo:27017"))
    return mongo[os.getenv("MONGO_DB", "osint")]["events"]


def describe(event: dict, ledger: SpendLedger, client: LeakRadarClient) -> bool:
    """Print the plan for one event. Returns True if a point would be spent."""
    meta = event.get("meta") or {}
    leak_id = str(meta.get("leakradar_id") or "")
    run_id, search, is_email, exactness = ApprovalWatcher._unlock_target(event)
    label, explanation = AIM[exactness]

    print(f"\n  event    {event.get('id')}")
    print(f"  title    {event.get('title', '')[:78]}")
    print(f"  dataset  {meta.get('dataset')}   risk {(event.get('risk') or {}).get('level')}")
    # The TAIL, not the head. A raw_files id is
    # '<container>:<long hash>__<long hash>.bin/<folder>/<file>:<line>' and the
    # only thing that differs between the three hits in one file is the line
    # number at the very end -- so a head-truncated id made three different
    # records look identical, which is exactly the confusion this tool exists
    # to prevent.
    if leak_id:
        shown = leak_id if len(leak_id) <= 66 else "..." + leak_id[-63:]
        print(f"  record   {shown}")

    if not run_id:
        print("  VERDICT  cannot unlock: this event carries no notification_run_id.")
        return False

    previous = ledger.get(leak_id) if leak_id else None
    if previous and previous.get("state") in ("committed", "done"):
        print(f"  VERDICT  already paid for ({previous.get('state')}). A re-approval re-reads "
              "it for FREE.")
        return False

    print(f"  aim      {label} -- {explanation}")
    if exactness == "none":
        print("  VERDICT  REFUSED by the client. No point at risk.")
        return False

    params = {"max": 1}
    if search:
        params["search"] = search
    if is_email is not None:
        params["is_email"] = "true" if is_email else "false"
    print(f"  request  POST /notification_runs/{run_id}/leaks/unlock")
    print(f"           params {params}")
    print("  cost     1 point (max=1 is the hard rail: one approval, one record)")

    # How many items in this run would that term match? Free to find out, and it
    # turns "maybe not this one" into a number.
    if exactness == "asset":
        try:
            items = client.run_items(run_id)
            matching = [i for i in items
                        if search.lower() in str(i.get("entry_path", "")).lower()
                        or search.lower() in str(i.get("id", "")).lower()]
            print(f"  scope    this run holds {len(items)} item(s); the point buys 1 of them")
            if matching:
                print(f"           (the term appears in {len(matching)} item id/path(s))")
        except LeakRadarError as exc:
            print(f"  scope    could not list the run's items: {exc}")
    return True


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__,
                                     formatter_class=argparse.RawDescriptionHelpFormatter)
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument("--pending", action="store_true",
                       help=f"every event whose report carries '{APPROVED_LABEL}'")
    group.add_argument("--event", help="one pipeline event id")
    group.add_argument("--run", help="the newest event from one notification run")
    parser.add_argument("--limit", type=int, default=10)
    args = parser.parse_args()

    token = os.getenv("LEAKRADAR_TOKEN", "")
    if not token:
        print("ERROR LEAKRADAR_TOKEN is not set", file=sys.stderr)
        return 2
    client = LeakRadarClient(token=token, dry_run=True)
    ledger = SpendLedger(os.getenv("LEAKRADAR_LEDGER", DEFAULT_LEDGER))

    try:
        events = events_collection()
    except Exception as exc:  # noqa: BLE001
        print(f"ERROR could not reach MongoDB: {exc}", file=sys.stderr)
        return 2

    if args.event:
        found = [events.find_one({"id": args.event})]
        if not found[0]:
            print(f"ERROR no event with id {args.event}", file=sys.stderr)
            return 1
    elif args.run:
        found = list(events.find({"meta.notification_run_id": str(args.run)}).limit(args.limit))
        if not found:
            print(f"ERROR no stored event belongs to run {args.run}", file=sys.stderr)
            return 1
    else:
        # The reports an operator has actually approved. Resolved the same way
        # the watcher does it, so what this prints is what the watcher will do.
        try:
            from pycti import OpenCTIApiClient

            from leakradar.approval_watcher import label_filter_for

            octi = OpenCTIApiClient(
                os.getenv("OPENCTI_URL", "http://opencti:8080"),
                os.getenv("OPENCTI_TOKEN", ""),
                ssl_verify=False,
                log_level="error",
            )
            # The same query the watcher runs, so this prints what it will do --
            # not what a similar-looking query would find.
            reports = octi.stix_domain_object.list(
                filters=label_filter_for(octi, APPROVED_LABEL), first=args.limit) or []
        except Exception as exc:  # noqa: BLE001
            print(f"ERROR could not ask OpenCTI which reports are approved: {exc}",
                  file=sys.stderr)
            return 2

        if not reports:
            print(f"\nNo report currently carries '{APPROVED_LABEL}'. Nothing would be "
                  "unlocked.\n")
            print("  To queue one: open the report in OpenCTI and add that label.\n")
            return 0
        found = []
        for report in reports:
            watcher_event_id = ""
            for node in external_refs(report):
                if node.get("source_name") == "pipeline-event-id":
                    watcher_event_id = str(node.get("external_id") or "")
                    break
            document = events.find_one({"id": watcher_event_id}) if watcher_event_id else None
            if document:
                found.append(document)
            else:
                print(f"\n  report {report.get('id')} ({report.get('name', '')[:50]}) "
                      "does not map to a stored event -- the watcher will label it "
                      "unlock-failed and spend nothing.")

    balance = None
    try:
        balance = client.points_remaining()
    except LeakRadarError:
        pass

    manual_spent = ledger.spent_today("manual")
    ceiling = int(os.getenv("LEAKRADAR_MAX_PER_DAY", "0") or 0)
    dry_run = os.getenv("LEAKRADAR_DRY_RUN", "true").lower() not in ("false", "0", "no")

    print(f"\nPoints available: {balance if balance is not None else 'unknown'}")
    print(f"Spent by this platform today - approved: {manual_spent}"
          f"   automatic: {ledger.spent_today('auto')}")
    if ceiling > 0:
        print(f"Today's ceiling on approved unlocks: {ceiling} "
              f"({max(0, ceiling - manual_spent)} left)")
    else:
        print("Today's ceiling on approved unlocks: NONE "
              "(set LEAKRADAR_MAX_PER_DAY=1 before the first real spend)")
    print(f"DRY_RUN is {'ON' if dry_run else 'OFF'} for this container")

    would_spend = 0
    for event in found[: args.limit]:
        if event and describe(event, ledger, client):
            would_spend += 1

    print(f"\n  TOTAL: {would_spend} point(s) would be spent. Nothing was sent.\n")
    if would_spend and ceiling > 0 and would_spend > max(0, ceiling - manual_spent):
        allowed = max(0, ceiling - manual_spent)
        print(f"  The ceiling caps that at {allowed} today; the rest keep their label")
        print("  and are handled tomorrow. Nothing is dropped.\n")
    if would_spend:
        print("  To actually spend, the watcher container must run with")
        print("  LEAKRADAR_DRY_RUN=false. Every point still needs its own label.\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
