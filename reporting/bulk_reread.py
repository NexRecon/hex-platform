#!/usr/bin/env python3
"""Fetch the content of raw parts this account ALREADY paid for. Costs nothing.

THE PROBLEM IT SOLVES
---------------------
After re-assessment, 55 findings read:

    raw_file_block   severity=unknown   applies=confirmed   -> needs_verification

They concern a monitored asset, and the severity is unknown for one reason:
the content is locked, so all we have is a file name. "Passwords.txt" is a
signal, not evidence.

Meanwhile the account has already paid to unlock ~100 raw parts. A part that
is already unlocked can be fetched again WITHOUT auto_unlock, so re-reading it
costs nothing. This tool finds the overlap and pulls that content in, which
turns "unknown severity, needs verification" into a real judgement based on
what the file actually contains.

WHY IT CANNOT SPEND A POINT
---------------------------
Not a promise - a structure. In leakradar/client.py:

    if approved:
        params["auto_unlock"] = "true"      # only ever sent when approved
    if self.dry_run and approved:
        return {...}                        # blocked before the request
    ...
    if approved and not expect_free:
        self.points_spent += 1

This tool calls raw_part(approved=False), always, with no flag to change it.
So `auto_unlock` is never sent, and the provider only unlocks on auto_unlock.
The client is also constructed with dry_run=True, which would block a purchase
even if `approved` were somehow true.

On top of that: points are read before and after, and the run ABORTS if the
balance moved at all. If a single point is spent, something is wrong with an
assumption here and stopping is the right answer.

WHAT IT WRITES
--------------
Encrypted evidence, through the same EvidenceStore the reporting UI uses, with
the same parent_event_id link - so the content appears in the PDF report
exactly as a manual re-read would. It writes nothing else: no event field, no
assessment. Re-run tools/reassess.py afterwards to turn the new evidence into
new verdicts.

Passwords never enter the event or the log: matching_evidence() returns
has_password / password_strength / password_length, never the password.

Usage, inside the reporting container:

    python bulk_reread.py                 # preview: what is free to fetch
    python bulk_reread.py --limit 5 --apply
    python bulk_reread.py --apply         # all of them
"""

from __future__ import annotations

import argparse
import os
import sys
from collections import Counter


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--apply", action="store_true", help="fetch and store (default: preview only)")
    parser.add_argument("--limit", type=int, default=0, help="stop after N events (0 = all)")
    parser.add_argument("--include-with-evidence", action="store_true",
                        help="also re-fetch events that already have evidence stored")
    args = parser.parse_args()

    from pymongo import MongoClient
    from platform_common.evidence import EvidenceStore
    from leakradar.client import LeakRadarClient, LeakRadarError
    from leakradar.stealer_log import matching_evidence

    db = MongoClient(os.environ["MONGO_URI"])[os.environ.get("MONGO_DB", "osint")]

    # dry_run=True is the second lock. approved=False below is the first.
    client = LeakRadarClient(token=os.environ["LEAKRADAR_TOKEN"], dry_run=True)

    try:
        points_before = client.points_remaining()
    except Exception:
        points_before = None

    try:
        paid = client.unlocked_parts(page_size=100)
    except LeakRadarError as exc:
        print(f"could not list the parts already paid for: {exc}", file=sys.stderr)
        return 2

    # DO NOT PREDICT WHAT IS PAID. An earlier version keyed on (container,
    # entry_path), assuming a point buys a whole entry. It does not: the paid
    # record carries `first_unlocked_seq`, and a different seq of the same
    # entry came back with censored=True while a genuinely unlocked part came
    # back censored=False. The entry-level guess produced 7 "free" parts that
    # were all censored, and reported them as "no match".
    #
    # So the provider is asked instead of modelled. Fetching with
    # approved=False is free whatever the answer, so every candidate is
    # fetched and the response's own `censored` flag decides. No billing rule
    # has to be inferred, and a change in that rule cannot silently mislead us.
    paid_seqs = {(str(p.get("container_id")), str(p.get("entry_path") or ""), str(p.get("first_unlocked_seq")))
                 for p in paid}
    print(f"parts already paid for : {len(paid)}  (informational; the censored flag decides)")

    query = {"source": "leakradar", "meta.entry_path": {"$exists": True}, "meta.seq": {"$ne": None}}
    candidates = list(db.events.find(query))
    print(f"raw_files findings     : {len(candidates)}")

    free, already, known_paid = [], 0, 0
    for event in candidates:
        meta = event.get("meta", {})
        if not args.include_with_evidence and db.evidence_index.count_documents({"parent_event_id": event["id"]}):
            already += 1
            continue
        if (str(meta.get("container_id")), str(meta.get("entry_path")), str(meta.get("seq"))) in paid_seqs:
            known_paid += 1
        free.append(event)

    print(f"  already have evidence: {already}")
    print(f"  listed as paid by seq: {known_paid}")
    print(f"  to probe (free)      : {len(free)}")

    if not args.apply:
        print()
        print("  A probe is free: approved=False never sends auto_unlock, so a locked")
        print("  part simply comes back censored and is skipped. Re-run with --apply")
        print("  to probe and store whatever is readable.")
        for event in free[:10]:
            meta = event["meta"]
            print(f"    container {meta.get('container_id')} seq {meta.get('seq')}  "
                  f"{str(meta.get('entry_path'))[-56:]}")
        if len(free) > 10:
            print(f"    ... and {len(free) - 10} more")
        return 0

    evidence = EvidenceStore(db, os.getenv("EVIDENCE_KEY_FILE", "/var/lib/reporting/evidence.key"), create=True)
    targets = free[:args.limit] if args.limit else free
    results = Counter()
    stored = 0

    for event in targets:
        meta = event["meta"]
        eid = event["id"]
        try:
            # approved=False: no auto_unlock, so the provider cannot charge.
            result = client.raw_part(int(meta["container_id"]), meta["entry_path"], int(meta["seq"]),
                                     approved=False)
        except LeakRadarError as exc:
            results["fetch_failed"] += 1
            print(f"  ! {eid}: {exc}")
            continue

        # The provider's own verdict on whether we may read this part. A
        # censored part is simply not ours yet; it is NOT a reason to retry
        # with approved=True, and storing a censored body would file masked
        # placeholder text as evidence.
        if result.get("censored"):
            results["censored_still_locked"] += 1
            continue

        text = result.get("text") or result.get("content") or ""
        if not text:
            results["no_content"] += 1
            continue

        records = matching_evidence(text, meta.get("monitored_value", ""))
        if not records:
            # The block came back but nothing in it matches our asset. Storing
            # it would file someone else's data as our finding.
            results["no_match"] += 1
            continue

        for index, record in records.items():
            evidence.save("leakradar", str(meta.get("leakradar_id", eid)) + "#" + str(index), eid,
                          {"kind": "raw_stanza", "record": record,
                           "container_id": meta["container_id"], "entry_path": meta["entry_path"],
                           "seq": meta["seq"], "monitored_value": meta.get("monitored_value")})
            stored += 1
        results["stored"] += 1
        db.audit_log.insert_one({"action": "bulk_reread", "event_id": eid,
                                 "records": len(records), "tool": "reporting/bulk_reread.py"})

    print()
    for key in ("stored", "censored_still_locked", "no_content", "no_match", "fetch_failed"):
        if results[key]:
            print(f"  {key:<14} {results[key]}")
    print(f"  evidence records written: {stored}")

    # The hard stop. client.points_spent must be 0 because approved was never
    # true; the provider balance is checked too, in case the billing rule is
    # not what this code believes.
    print(f"\n  points the client counted as spent: {client.points_spent}")
    if client.points_spent:
        print("  ABORTING: a point was counted as spent. This tool must never spend.", file=sys.stderr)
        return 3
    if points_before is not None:
        try:
            points_after = client.points_remaining()
            print(f"  provider balance: {points_before} -> {points_after}")
            if points_after < points_before:
                print("  ABORTING: the provider balance dropped. A free re-read was billed -",
                      file=sys.stderr)
                print("  the assumption that a paid entry is free to re-fetch is wrong. Stop and check.",
                      file=sys.stderr)
                return 3
        except Exception:
            print("  (could not re-read the balance; check it manually with points_audit.py)")

    if results["stored"]:
        print("\nNow re-assess, so the new content becomes a real verdict:")
        print("  docker exec osint-lab-pipeline-service-1 python tools/reassess.py --apply")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
