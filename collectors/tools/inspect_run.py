#!/usr/bin/env python3
"""Show what one notification run actually contains, field by field.

    docker exec osint-lab-leakradar-collector-1 python tools/inspect_run.py
    docker exec osint-lab-leakradar-collector-1 python tools/inspect_run.py 204997
    ... --full        print the whole first item, not just its field names

WHY A FILE AND NOT `python -c`
------------------------------
Inline Python through `docker exec` from PowerShell loses its quoting -- this
project has already lost time to exactly that. Anything meant to be run against
a container lives in tools/ and ships in the image.

WHAT IT IS FOR
--------------
`/notification_runs` reports a `dataset`, and the items inside a run take a
different SHAPE per dataset:

    stealer_logs / combolist   a credential   (url, username, password, ...)
    raw_files                  a file hit     (file name, container, path, ...)
    dark_web                   a post

The normalizer was written for the first shape. Feeding it the others produces
a dead letter, correctly but uselessly. This prints the real field names so a
mapping can be written from what the API returns rather than from a guess --
the mistake that cost this integration a full rewrite once already.

Free, read-only, spends nothing. Passwords are never printed.
"""

from __future__ import annotations

import argparse
import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from leakradar.client import LeakRadarClient, LeakRadarError  # noqa: E402
# One definition of what may not be printed, shared by every tool that shows a
# LeakRadar record. It used to be copied into each of them, which is how a field
# ends up hidden by one tool and printed by the next.
from leakradar.redact_log import NEVER_PRINT, safe_for_log  # noqa: E402


def describe(value: object) -> str:
    if value is None:
        return "null"
    if isinstance(value, bool):
        return f"bool  {value}"
    if isinstance(value, int):
        return f"int   {value}"
    if isinstance(value, float):
        return f"float {value}"
    if isinstance(value, str):
        shown = value if len(value) <= 70 else value[:70] + "..."
        return f'str   "{shown}"'
    if isinstance(value, list):
        inner = type(value[0]).__name__ if value else "?"
        return f"list  {len(value)} x {inner}"
    if isinstance(value, dict):
        return f"dict  keys={sorted(value)[:8]}"
    return type(value).__name__


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__,
                                     formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("run_id", nargs="?", help="omit to use the newest run")
    parser.add_argument("--full", action="store_true",
                        help="print the first item in full (secrets still hidden)")
    parser.add_argument("--limit", type=int, default=5)
    args = parser.parse_args()

    token = os.getenv("LEAKRADAR_TOKEN", "")
    if not token:
        print("ERROR LEAKRADAR_TOKEN is not set")
        return 2
    client = LeakRadarClient(token=token, dry_run=True)

    run_id = args.run_id
    dataset = "?"
    try:
        runs = client.notification_runs()
    except LeakRadarError as exc:
        print(f"ERROR could not list runs: {exc}")
        return 2

    if not runs:
        print("\nNo notification runs on this account.\n")
        return 1

    by_dataset: dict[str, int] = {}
    for run in runs:
        by_dataset[str(run.get("dataset"))] = by_dataset.get(str(run.get("dataset")), 0) + 1
    print(f"\n{len(runs)} run(s) available, by dataset:")
    for name, count in sorted(by_dataset.items(), key=lambda kv: -kv[1]):
        print(f"   {name:16} {count}")

    if run_id is None:
        run_id = str(runs[0].get("id"))
        dataset = str(runs[0].get("dataset"))
        print(f"\nUsing the newest run: {run_id} (dataset {dataset})")
    else:
        for run in runs:
            if str(run.get("id")) == str(run_id):
                dataset = str(run.get("dataset"))
                break

    # The RUN object matters as much as its items: a raw-file hit carries no
    # indicator of its own, so the only thing that says WHICH monitored asset
    # matched lives here, not in the item.
    run_object = next((r for r in runs if str(r.get("id")) == str(run_id)), None)
    if run_object:
        print(f"\n   FIELDS of run {run_id} itself")
        print("   " + "-" * 62)
        for key in sorted(run_object):
            print(f"   {key:24} {describe(run_object[key])}")

    try:
        items = client.run_items(str(run_id), limit=args.limit)
    except LeakRadarError as exc:
        print(f"\nERROR could not fetch items for run {run_id}: {exc}\n")
        return 2

    print(f"\nrun {run_id}: {len(items)} item(s) returned\n")
    if not items:
        print("   The run exists but exposes no items.\n")
        return 1

    first = items[0]
    print("   FIELDS in the first item")
    print("   " + "-" * 62)
    for key in sorted(first):
        if key.lower() in NEVER_PRINT:
            present = "present" if first[key] else "empty"
            print(f"   {key:24} <hidden>  ({present})")
        else:
            print(f"   {key:24} {describe(first[key])}")

    if args.full:
        safe = {k: ("<hidden>" if k.lower() in NEVER_PRINT else v) for k, v in first.items()}
        print("\n   FULL first item")
        print("   " + "-" * 62)
        print(json.dumps(safe, indent=2, ensure_ascii=False)[:3000])

    # Does our normalizer stand a chance with this shape?
    #
    # This verdict used to check only url/username and declare anything else
    # unhandled. That was correct when the credential mapping was the only one,
    # and it went STALE the moment the raw_files mapping landed: the tool kept
    # printing "a mapping for this dataset is needed" about a dataset that had
    # one. A diagnostic that is out of date is worse than none, because it is
    # believed. So the verdict now names which mapping applies, and what each
    # one still needs.
    print()
    has_url = bool(first.get("url"))
    has_user = bool(first.get("username"))
    is_raw = dataset == "raw_files" or str(first.get("item_type", "")).lower() == "raw"

    if has_url or has_user:
        print("   MAPPING: the credential path (normalize_credential_record).")
        print("   It has url and/or username, so it normalizes as it arrives.")
    elif is_raw:
        print("   MAPPING: the raw-file path (normalize_raw_file_record).")
        print("   A raw hit carries NO indicator of its own -- no url, no username,")
        print("   nothing of ours by name -- so the collector resolves")
        print("   notification_id -> the monitored value and attaches it as")
        print("   `notification_value`. Without that the record dead-letters, on")
        print("   purpose and visibly.")
        run_notification = (run_object or {}).get("notification_id")
        print(f"   this run's notification_id: {run_notification!r}"
              f"{'  (resolvable)' if run_notification is not None else '  -- MISSING'}")

        triple = (first.get("container_id"), first.get("entry_path"), first.get("seq"))
        if all(part not in (None, "") for part in triple):
            container_id, entry_path, seq = triple
            print("\n   UNLOCKING: addressable EXACTLY, by container_id + entry_path + seq")
            print("   (GET /search/raw/part). One approval buys this one line, not one")
            print("   of several in the file. Ready to paste -- free without the flag:")
            print()
            print("     python tools/unlock_once.py \\")
            print(f"       --container {container_id} \\")
            print(f'       --entry-path "{entry_path}" \\')
            print(f"       --seq {seq}")
        else:
            print("\n   UNLOCKING: not addressable -- this item is missing one of")
            print("   container_id / entry_path / seq, so GET /search/raw/part cannot")
            print("   be aimed at it and no point should be spent on it.")
    else:
        print("   MAPPING: NONE. This shape has no url, no username, and is not a raw")
        print("   item, so the normalizer raises LeakRadarShapeError and the record is")
        print("   dead-lettered. A mapping for this dataset has to be written from the")
        print("   field list above.")
        print(f"   dataset = {dataset!r}  item_type = {first.get('item_type')!r}")

    print("\n   A safe one-line summary of each item:")
    for item in items[:3]:
        print(f"      {safe_for_log(item)}")
    print()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
