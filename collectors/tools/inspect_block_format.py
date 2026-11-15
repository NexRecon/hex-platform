#!/usr/bin/env python3
"""Describe the SHAPE of an unlocked block, never its contents.

    python tools/inspect_block_format.py --container 214708 --seq 11038 \
        --entry-path "<path>" --match 185.89.98.12

    # or, simpler: take all three from a stored event
    python tools/inspect_block_format.py --event-id <id>

FREE. The part is already paid for, so re-reading it with approved=False
returns it uncensored and bills nothing. The tool refuses to run with
approved=True; it has no code path that can spend.

WHY THIS EXISTS
---------------
One point bought a real block: 32,100 characters, 408 lines, uncensored. The
parser then reported stanzas=1, stanzas_with_password=0, stanzas_with_url=0,
unlabelled_lines=408. Every line was unrecognised. So the question "is our
asset in this block?" could not even be asked - a parser that understands
nothing finds nothing, and `matched=0` means only that.

NOTHING SENSITIVE LEAVES THIS TOOL
----------------------------------
A leak block is exactly the material that must not be printed. So this reports
STRUCTURE only:

  * counts of lines by the delimiter they contain
  * how many lines fit each known format
  * whether the monitored value occurs at all - a count, never a line
  * a skeleton sample, with every letter replaced by 'a' and every digit by
    '9', so the layout is visible and the data is not

That is enough to identify a format and not enough to leak one credential.
"""

from __future__ import annotations

import argparse
import os
import re
import sys
from collections import Counter

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from leakradar.client import LeakRadarClient, LeakRadarError  # noqa: E402

STANZA_KEYS = ("SOFT:", "URL:", "USER:", "PASS:", "HOST:", "LOGIN:", "PASSWORD:",
               "APPLICATION:", "USERNAME:")


def skeleton(line: str, width: int = 100) -> str:
    """Keep the punctuation and the layout, discard every character of data."""
    out = re.sub(r"[A-Za-z]", "a", line)
    out = re.sub(r"[0-9]", "9", out)
    out = re.sub(r"a{4,}", lambda m: f"a{{{len(m.group())}}}", out)
    out = re.sub(r"9{4,}", lambda m: f"9{{{len(m.group())}}}", out)
    return out[:width]


def describe(text: str, match: str = "") -> None:
    lines = text.splitlines()
    print(f"\ncharacters : {len(text)}")
    print(f"lines      : {len(lines)}")
    blank = sum(1 for line in lines if not line.strip())
    print(f"blank lines: {blank}")

    print("\n--- delimiters (lines containing each) ---")
    for name, needle in (("colon  :", ":"), ("pipe   |", "|"), ("semi   ;", ";"),
                         ("tab    \\t", "\t"), ("comma  ,", ","), ("space", " ")):
        count = sum(1 for line in lines if needle in line)
        print(f"  {name:12} {count:5}  ({100 * count // max(len(lines), 1)}%)")

    print("\n--- known formats ---")
    stanza_lines = sum(1 for line in lines
                       if any(line.strip().upper().startswith(k) for k in STANZA_KEYS))
    print(f"  stanza keys (SOFT:/URL:/USER:/PASS:...)  {stanza_lines}")

    ulp = sum(1 for line in lines if line.count(":") >= 2 and "://" in line)
    print(f"  url:user:pass (contains '://' + 2 colons) {ulp}")

    bare = sum(1 for line in lines
               if line.count(":") == 1 and "://" not in line and line.strip())
    print(f"  user:pass (one colon, no scheme)          {bare}")

    at_sign = sum(1 for line in lines if "@" in line)
    print(f"  lines containing '@'                      {at_sign}")

    print("\n--- first tokens, most common ---")
    firsts = Counter()
    for line in lines:
        token = line.strip().split(":", 1)[0].split()[0] if line.strip() else ""
        if token:
            firsts[token[:24]] += 1
    for token, count in firsts.most_common(12):
        print(f"  {count:5}  {skeleton(token, 40)}")

    if match:
        hits = text.lower().count(match.lower())
        print(f"\n--- the monitored value ---")
        print(f"  '{match}' occurs {hits} time(s) in this block")
        if hits:
            print("  => it IS here. The parser is what failed, not the purchase.")
            for index, line in enumerate(lines):
                if match.lower() in line.lower():
                    print(f"  first at line {index + 1}, shape:")
                    print(f"    {skeleton(line)}")
                    break
        else:
            print("  => NOT in this block. The point bought the wrong part;")
            print("     the match is in another seq of the same entry.")

    print("\n--- skeleton of the first 12 non-blank lines ---")
    print("    (letters -> a, digits -> 9; punctuation and layout kept)")
    shown = 0
    for line in lines:
        if not line.strip():
            continue
        print(f"  {skeleton(line)}")
        shown += 1
        if shown >= 12:
            break


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__,
                                     formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--container", type=int)
    parser.add_argument("--entry-path")
    parser.add_argument("--seq", type=int)
    parser.add_argument("--event-id", help="take all three from a stored event")
    parser.add_argument("--match", default="", help="monitored value to look for")
    args = parser.parse_args()

    container, entry_path, seq, match = args.container, args.entry_path, args.seq, args.match

    if args.event_id:
        from pymongo import MongoClient
        db = MongoClient(os.environ["MONGO_URI"])[os.environ.get("MONGO_DB", "osint")]
        event = db.events.find_one({"id": args.event_id})
        if not event:
            print(f"no event with id {args.event_id}")
            return 2
        meta = event.get("meta") or {}
        container = container or meta.get("container_id")
        entry_path = entry_path or meta.get("entry_path")
        seq = seq if seq is not None else meta.get("seq")
        match = match or str(meta.get("monitored_value") or "")

    if container is None or not entry_path or seq is None:
        print("need --container, --entry-path and --seq (or --event-id)")
        return 2

    client = LeakRadarClient(token=os.environ.get("LEAKRADAR_TOKEN", ""), dry_run=False)
    print(f"reading container={container} seq={seq} (FREE: approved stays False)")
    try:
        # approved=False is the whole safety property here: this call cannot bill.
        result = client.raw_part(container, entry_path, seq)
    except LeakRadarError as exc:
        print(f"the read failed: {exc}")
        return 1

    if result.get("censored"):
        print("\nthis part came back CENSORED - it is not unlocked, so there is")
        print("nothing to describe. Nothing was spent.")
        return 1

    text = result.get("text") or result.get("content") or ""
    if not text:
        print("\nthe response carried no body at all.")
        return 1
    describe(text, match)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
