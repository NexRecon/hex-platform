#!/usr/bin/env python3
"""Apply the current assessment policy to events already stored.

WHY THIS IS NEEDED
------------------
The assessment runs during processing, so every event that arrived before the
engine existed has no `assessment` block. On this platform that is 166 events:
the entire corpus reads "لم يُقيَّم" in the report and counts as nothing in the
priority summary. The engine is useless on a backlog until the backlog is run
through it.

It is also needed every time the policy changes. A policy edit that nobody
applies is a policy that describes nothing.

WHAT IT WILL NOT DO
-------------------
* It never writes without `--apply`. The default is a preview that prints what
  WOULD change and touches nothing.
* It never changes `risk`, `meta`, `tags`, evidence, or anything else. Only the
  `assessment` block, and only on events it was asked to cover.
* It never unlocks anything, contacts LeakRadar, or spends a point. It reads
  Mongo and writes Mongo.
* It does not delete the previous assessment silently: `--apply` records the
  one it replaced in `assessment_history`, with the policy version and the
  timestamp, so a re-run can always be explained or compared. That collection
  is append-only here; nothing in this tool removes from it.

A re-assessment that cannot be audited is a re-assessment nobody can defend in
a review, which is the whole reason the four fields exist.

Usage, from inside the pipeline container:

    python tools/reassess.py                 # preview everything
    python tools/reassess.py --limit 20      # preview a sample
    python tools/reassess.py --only-missing  # only events never assessed
    python tools/reassess.py --apply         # write
"""

from __future__ import annotations

import argparse
import json
import os
import sys
from collections import Counter
from datetime import datetime, timezone

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from app.assessment import AssessmentEngine, PolicyError  # noqa: E402
from app.schema import CanonicalEvent  # noqa: E402

PRIORITY_ORDER = ("urgent", "high", "normal", "track", "needs_verification")


def connect():
    from pymongo import MongoClient

    uri = os.environ.get("MONGO_URI")
    if not uri:
        print("MONGO_URI is not set - run this inside the pipeline container.", file=sys.stderr)
        raise SystemExit(2)
    return MongoClient(uri, serverSelectionTimeoutMS=8000)[os.environ.get("MONGO_DB", "osint")]


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--apply", action="store_true", help="write the results (default: preview only)")
    parser.add_argument("--limit", type=int, default=0, help="stop after N events (0 = all)")
    parser.add_argument("--only-missing", action="store_true", help="skip events that already carry an assessment")
    parser.add_argument("--policy", default=os.environ.get("ASSESSMENT_POLICY_FILE", "/app/config/assessment_policies.json"))
    parser.add_argument("--show", type=int, default=5, help="print this many sample verdicts")
    args = parser.parse_args()

    try:
        engine = AssessmentEngine.from_file(args.policy)
    except PolicyError as exc:
        print(f"policy unusable, nothing done: {exc}", file=sys.stderr)
        return 2

    db = connect()
    query = {"assessment": {"$exists": False}} if args.only_missing else {}
    total = db.events.count_documents(query)
    print(f"policy        : {args.policy} (version {engine.policy.version})")
    print(f"events to read: {total}" + ("  [only ones never assessed]" if args.only_missing else ""))
    print(f"mode          : {'APPLY - will write' if args.apply else 'preview - nothing will be written'}")
    print()

    before = Counter()
    after = Counter()
    changed = unchanged = failed = 0
    samples = []

    cursor = db.events.find(query, no_cursor_timeout=False)
    if args.limit:
        cursor = cursor.limit(args.limit)

    for doc in cursor:
        doc.pop("_id", None)
        old = (doc.get("assessment") or {}).get("handling_priority")
        before[old or "(none)"] += 1
        try:
            event = CanonicalEvent.from_dict(doc)
            result = engine.assess(event)
        except Exception as exc:  # a single malformed event must not stop the run
            failed += 1
            print(f"  ! {doc.get('id', '?')}: {type(exc).__name__}: {exc}")
            continue

        after[result.handling_priority] += 1
        if old == result.handling_priority and doc.get("assessment"):
            unchanged += 1
        else:
            changed += 1
            if len(samples) < args.show:
                samples.append((doc.get("id", "?"), str(doc.get("title", ""))[:60], old, result))

        if args.apply:
            previous = doc.get("assessment")
            db.events.update_one({"id": doc["id"]}, {"$set": {"assessment": result.to_dict()}})
            db.assessment_history.insert_one({
                "event_id": doc["id"],
                "at": datetime.now(timezone.utc).isoformat(),
                "policy_version": engine.policy.version,
                "policy_file": args.policy,
                "tool": "tools/reassess.py",
                "previous": previous,       # None when it was never assessed
                "result": result.to_dict(),
            })

    if samples:
        print("sample verdicts:")
        for eid, title, old, result in samples:
            print(f"  {eid}  {title}")
            print(f"    {old or '(not assessed)'}  ->  {result.handling_priority}")
            print(f"    type={result.information_type}  severity={result.technical_severity}  applies={result.asset_applicability}")
        print()

    print("priority, before -> after:")
    for key in PRIORITY_ORDER + ("(none)",):
        b, a = before.get(key, 0), after.get(key, 0)
        if b or a:
            print(f"  {key:<20} {b:>5}  ->  {a:>5}")
    print()
    print(f"changed {changed}   unchanged {unchanged}   failed {failed}")

    if after.get("needs_verification"):
        print()
        print(f"{after['needs_verification']} event(s) need verification. That is not 'low' -")
        print("it is what the policy could not decide. They stay visible on purpose.")

    if not args.apply:
        print()
        print("Nothing was written. Re-run with --apply to save these results.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
