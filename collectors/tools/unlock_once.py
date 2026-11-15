#!/usr/bin/env python3
"""Unlock ONE record deliberately and print the response shape. SPENDS 1 POINT.

    # see what it would do -- free
    docker exec osint-lab-leakradar-approval-1 python tools/unlock_once.py \
        --run 204997 --search 94.231.199.98

    # actually do it -- ONE point
    docker exec osint-lab-leakradar-approval-1 python tools/unlock_once.py \
        --run 204997 --search 94.231.199.98 --yes-spend-one-point

WHY THIS EXISTS
---------------
One thing about unlocking is still unknown and cannot be reasoned out: WHAT THE
RESPONSE CONTAINS for a raw-file part. The balance log proves the operation
exists and costs one point per part (`kind=raw_unlock_part`), but not whether it
returns a credential record with an id, a chunk of file content, or a download
reference. The normalizer and `_feed_back` are written for records with ids, so
if it is something else the point gets spent and nothing is ingested -- and the
log line for that is easy to miss.

The alternative to spending a point is guessing, and guessing at this API's
shapes has already cost this integration a full rewrite. So: spend one, on
purpose, and look at it properly.

Going through a tool rather than an OpenCTI label is the point. A label means
waiting for a poll, then reading a log that prints a summary. This prints the
whole response -- every field name, type and nesting level -- which is what a
mapping has to be written from.

SAFETY
------
  * Without --yes-spend-one-point it prints the plan and exits. Nothing is sent.
  * max=1, so one call unlocks one record. The client refuses an empty search.
  * The spend is written to the SAME ledger the approval watcher uses, so a
    later approval of that record re-reads it for free instead of paying twice.
  * Passwords and other secrets are never printed: field names and types are,
    values of secret-looking fields are replaced. What the credential actually
    IS belongs in OpenCTI, through the pipeline, not in a terminal.
"""

from __future__ import annotations

import argparse
import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from leakradar.approval_watcher import DEFAULT_LEDGER, SpendLedger  # noqa: E402
from leakradar.client import LeakRadarClient, LeakRadarError, PointsRefused  # noqa: E402
from leakradar.redact_log import NEVER_PRINT  # noqa: E402


def shape(value: object, key: str = "", depth: int = 0, out: list | None = None) -> list[str]:
    """Describe a response structurally: names, types, sizes -- not secrets."""
    out = out if out is not None else []
    pad = "  " * depth
    if key.lower() in NEVER_PRINT and value not in (None, "", [], {}):
        out.append(f"{pad}{key}: <hidden> ({type(value).__name__}, "
                   f"{len(value) if hasattr(value, '__len__') else 'n/a'} long)")
        return out
    if isinstance(value, dict):
        out.append(f"{pad}{key + ': ' if key else ''}dict with {len(value)} key(s)")
        for inner_key in sorted(value):
            shape(value[inner_key], inner_key, depth + 1, out)
    elif isinstance(value, list):
        out.append(f"{pad}{key + ': ' if key else ''}list of {len(value)}")
        if value:
            shape(value[0], "[0]", depth + 1, out)
            if len(value) > 1:
                out.append(f"{'  ' * (depth + 1)}... {len(value) - 1} more of the same")
    elif isinstance(value, str):
        shown = value if len(value) <= 80 else value[:80] + "..."
        out.append(f'{pad}{key}: str "{shown}"')
    else:
        out.append(f"{pad}{key}: {type(value).__name__} {value}")
    return out


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__,
                                     formatter_class=argparse.RawDescriptionHelpFormatter)
    # Two modes, because there are two endpoints. A raw-file hit is addressed by
    # (container_id, entry_path, seq) through GET /search/raw/part, and a
    # credential by a search term through POST /notification_runs/{id}/leaks/unlock.
    # Sending a raw hit to the second one is what returned 400.
    parser.add_argument("--run", help="notification run id (credential mode)")
    parser.add_argument("--search",
                        help="the term that picks the record: an account name or a url")
    parser.add_argument("--container", type=int,
                        help="container_id (raw mode -- from the event's meta)")
    parser.add_argument("--entry-path", dest="entry_path",
                        help="entry_path inside the container (raw mode)")
    parser.add_argument("--seq", type=int, help="seq of the part (raw mode)")
    parser.add_argument("--yes-spend-one-point", action="store_true",
                        help="required. Without it nothing is sent.")
    parser.add_argument("--ledger-id", default="",
                        help="the leakradar_id to record the spend against "
                             "(defaults to the id of the record that comes back)")
    parser.add_argument("--json", action="store_true",
                        help="also print the redacted response as JSON")
    args = parser.parse_args()

    raw_mode = args.container is not None and args.entry_path and args.seq is not None
    if not raw_mode and not (args.run and args.search):
        parser.error(
            "give either --container/--entry-path/--seq (a raw file part, addressed "
            "exactly) or --run/--search (a credential inside a notification run)")

    token = os.getenv("LEAKRADAR_TOKEN", "")
    if not token:
        print("ERROR LEAKRADAR_TOKEN is not set")
        return 2

    ledger = SpendLedger(os.getenv("LEAKRADAR_LEDGER", DEFAULT_LEDGER))
    # dry_run is decided by the flag, NOT by the container's env: this tool is
    # explicitly a deliberate spend, and reading LEAKRADAR_DRY_RUN here would
    # make the flag mean different things in different containers.
    client = LeakRadarClient(token=token, dry_run=not args.yes_spend_one_point)

    try:
        balance_before = client.points_remaining()
    except LeakRadarError:
        balance_before = None

    if raw_mode:
        print(f"\n  mode      RAW PART -- addressed exactly, not by a search term")
        print(f"  container {args.container}")
        print(f"  entry     {args.entry_path}")
        print(f"  seq       {args.seq}")
        print(f"  request   GET /search/raw/part?container_id={args.container}"
              f"&entry_path=...&seq={args.seq}&auto_unlock=true")
        # /raw/download/preview describes DOWNLOADING THE WHOLE ARCHIVE, billed
        # in bytes against the account's GB quota. It is NOT the cost of this
        # part, which is one point. Printing it as "preview" next to the request
        # made it read like the cost of what is about to happen -- it is a
        # different operation on a different meter, and confusing the two is how
        # someone approves a point and gets a 750 MB download.
        try:
            preview = client.preview_raw_cost(container_id=args.container,
                                              entry_path=args.entry_path)
            name = preview.get("original_file_name") or preview.get("file_name") or "?"
            size = preview.get("source_size_bytes")
            print(f"  archive   {name}"
                  + (f"  ({size:,} bytes)" if isinstance(size, int) else ""))
            print(f"  already unlocked: {preview.get('already_unlocked')}")
            print("  (that size is what DOWNLOADING THE WHOLE archive would cost from")
            print("   your GB quota -- a separate operation. This part costs 1 point.)")
        except LeakRadarError as exc:
            print(f"  archive   could not preview: {exc}")
    else:
        print(f"\n  mode      CREDENTIAL -- narrowed by a search term")
        print(f"  run       {args.run}")
        print(f"  search    {args.search!r}")
        print(f"  request   POST /notification_runs/{args.run}/leaks/unlock?max=1"
              f"&search={args.search}")
    print(f"  balance   {balance_before if balance_before is not None else 'unknown'}")
    print(f"  spent by this platform today: manual {ledger.spent_today('manual')}")

    if not args.yes_spend_one_point:
        print("\n  DRY RUN: nothing was sent and no point was spent.")
        print("  Add --yes-spend-one-point to actually unlock one record.\n")
        return 0

    print("\n  SPENDING ONE POINT...\n")
    reason = "tools/unlock_once.py: deliberate single unlock to learn the shape"
    ledger_key = args.ledger_id or (
        f"{args.container}:{args.entry_path}:{args.seq}" if raw_mode
        else f"unlock_once:{args.run}:{args.search}")
    try:
        if raw_mode:
            result = client.raw_part(args.container, args.entry_path, args.seq,
                                    approved=True, reason=reason)
        else:
            result = client.unlock_run(
                args.run, approved=True, max_items=1, search=args.search, reason=reason,
            )
    except PointsRefused as exc:
        print(f"  REFUSED (nothing spent): {exc}\n")
        return 1
    except LeakRadarError as exc:
        # The request may or may not have been billed -- record it as unknown so
        # a later approval does not assume it was free.
        ledger.record(ledger_key, "unknown", error=str(exc), mode="manual",
                      run_id=args.run or "")
        print(f"  FAILED, billing state UNKNOWN: {exc}")
        print("  Recorded as 'unknown' in the ledger. Check the balance log:")
        print("    python tools/points_audit.py\n")
        return 2

    # Record the spend before anything else can go wrong with printing it.
    items = result.get("items") if isinstance(result, dict) else None
    if not isinstance(items, list):
        items = [result] if isinstance(result, dict) else []
    ledger.record(ledger_key, "done", mode="manual", run_id=args.run or "",
                  via="tools/unlock_once.py")

    print("  THE RESPONSE, structurally (secrets hidden):")
    print("  " + "-" * 72)
    for line in shape(result):
        print("  " + line)
    print("  " + "-" * 72)

    if args.json:
        def scrub(node):
            if isinstance(node, dict):
                return {k: ("<hidden>" if k.lower() in NEVER_PRINT and v else scrub(v))
                        for k, v in node.items()}
            if isinstance(node, list):
                return [scrub(n) for n in node]
            return node

        print("\n  REDACTED JSON")
        print(json.dumps(scrub(result), indent=2, ensure_ascii=False)[:4000])

    # The question this tool was built to answer.
    print("\n  CAN THE PIPELINE INGEST THIS?")
    # The raw-part shape is checked FIRST, because it has neither an id nor
    # url/username and the generic checks below would call it unmappable -- which
    # is what they did, about the one shape this tool was built to fetch.
    if isinstance(result, dict) and (result.get("text") or result.get("content")):
        body = result.get("text") or result.get("content") or ""
        print("    This is a RAW PART: a block of the file's text, not a record.")
        print(f"    text length: {len(body)} characters"
              f"   censored: {result.get('censored')}")
        print(f"    offset {result.get('offset')}  seq {result.get('seq')}  "
              f"trim_overlap {result.get('trim_overlap')}")
        print("    `seq` is a BLOCK index, not a line number: one part is a chunk of")
        print("    the file, so a block holds many credentials and ours is inside it.")
        print("    NOT ingestible as-is, and it must not be stored as-is either --")
        print("    plaintext passwords never reach an event, the archive or a log.")
        print("    Next: read the format safely, then parse out only the lines that")
        print("    name your asset:")
        print("      python tools/inspect_part.py --container "
              f"{result.get('container_id')} \\")
        print('        --entry-path "<the same path>" \\')
        print(f"        --seq {result.get('seq')} --match <your monitored value>")
    elif not items:
        print("    NO -- the response carries no item list. The point was spent and")
        print("    _feed_back() would republish nothing. The mapping has to be written")
        print("    from the structure above; the ledger has the spend, so re-reading it")
        print("    afterwards is free.")
    else:
        first = items[0] if isinstance(items[0], dict) else {}
        has_id = bool(first.get("id"))
        usable = bool(first.get("url") or first.get("username"))
        print(f"    items returned: {len(items)}")
        print(f"    carries an id:  {has_id}")
        if usable:
            print("    YES -- it has url/username, so the credential normalizer reads it.")
        elif has_id:
            print("    PARTLY -- it has an id but no url/username, so it is a raw-file")
            print("    shape and needs notification_value attached, exactly like the")
            print("    locked path. Fields to map are listed above.")
        else:
            print("    NO -- neither an id nor url/username. A new mapping is needed.")

    try:
        after = client.points_remaining()
        if after is not None and balance_before is not None:
            print(f"\n  balance {balance_before} -> {after}  (cost {balance_before - after})")
    except LeakRadarError:
        pass
    print("\n  Confirm against the provider's own log:")
    print("    python tools/points_audit.py --limit 5\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
