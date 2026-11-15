#!/usr/bin/env python3
"""Learn the FORMAT of an unlocked raw part without printing its secrets. Free.

    docker exec osint-lab-leakradar-approval-1 python tools/inspect_part.py \
        --container 215414 --entry-path "...bin/.../All Passwords.txt" --seq 4 \
        --match 94.231.199.98

WHY THIS EXISTS
---------------
An unlocked part came back as `text`: 31,297 characters of a stealer log's
`All Passwords.txt`. Storing that as-is is out of the question -- the platform's
rule is that a password never reaches an event, the MinIO archive, the
dead-letter queue or a log line; only `has_password` and `password_strength` do.

So the block has to be parsed down to the few lines that actually mention our
asset, and turned into url / username / has_password. Writing that parser needs
the file's real format -- and the format cannot be read off a screen full of
live credentials.

This prints the SHAPE and nothing else:

  * how many lines, how long, what the dominant delimiter is
  * whether the file is labelled (`URL: ...`) or delimited (`url:user:pass`)
  * for the lines that mention OUR asset, a skeleton with every field replaced
    by <kind:length> -- except our own monitored value, which is ours to see

No other literal value from the file is ever printed. There is no flag to turn
that off.

FREE: the part is fetched WITHOUT auto_unlock, so it only succeeds on a part
already paid for, and it cannot bill. If it 4xx's, the part is still locked.
"""

from __future__ import annotations

import argparse
import os
import re
import sys
from collections import Counter

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from leakradar.client import LeakRadarClient, LeakRadarError  # noqa: E402

# Labels stealer logs use for the fields we care about. Matched case-insensitively
# at the start of a line, allowing ':' or '='.
LABELS = ("url", "host", "hostname", "soft", "software", "browser", "profile",
          "login", "user", "username", "usr", "email", "pass", "password", "pwd")
LABEL_RE = re.compile(rf"^\s*({'|'.join(LABELS)})\s*[:=]\s*(.*)$", re.IGNORECASE)

DELIMITERS = {":": "colon", "|": "pipe", "\t": "tab", ";": "semicolon", ",": "comma"}

# Field labels whose VALUE must never be echoed, even as a length.
SECRET_LABELS = {"pass", "password", "pwd"}


def classify(value: str) -> str:
    """A field's kind, without revealing it."""
    text = value.strip()
    if not text:
        return "empty"
    if text.startswith(("http://", "https://")):
        return "url"
    if "@" in text and "." in text.split("@")[-1]:
        return "email"
    if re.fullmatch(r"[\d.]+", text) and text.count(".") == 3:
        return "ipv4"
    if re.fullmatch(r"[A-Za-z0-9._-]+", text):
        return "word"
    return "mixed"


def skeleton(line: str, keep: str, delimiter: str | None) -> str:
    """The line with every field replaced by <kind:len>, except `keep`.

    `keep` is the monitored value -- our own asset, which the operator is
    entitled to see in place. Everything else becomes a shape.
    """
    def render(field: str) -> str:
        if keep and keep.lower() in field.lower():
            # Show our value, mask whatever surrounds it in the same field.
            index = field.lower().index(keep.lower())
            before, after = field[:index], field[index + len(keep):]
            head = f"<{len(before)}c>" if before else ""
            tail = f"<{len(after)}c>" if after else ""
            return f"{head}{keep}{tail}"
        return f"<{classify(field)}:{len(field.strip())}>"

    labelled = LABEL_RE.match(line)
    if labelled:
        label, value = labelled.group(1), labelled.group(2)
        if label.lower() in SECRET_LABELS:
            return f"{label}: <hidden:{len(value.strip())}>"
        return f"{label}: {render(value)}"
    if delimiter:
        return delimiter.join(render(part) for part in line.split(delimiter))
    return render(line)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__,
                                     formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--container", type=int, required=True)
    parser.add_argument("--entry-path", dest="entry_path", required=True)
    parser.add_argument("--seq", type=int, required=True)
    parser.add_argument("--match", default="",
                        help="your monitored value; the only literal ever shown")
    parser.add_argument("--context", type=int, default=3,
                        help="lines of stanza context around a match (default 3)")
    parser.add_argument("--max-matches", type=int, default=5)
    parser.add_argument("--probe", default="",
                        help="comma-separated seqs to test for FREE availability, e.g. "
                             "4,10,16 -- answers whether one point unlocked the whole "
                             "entry or just one block. Spends nothing.")
    args = parser.parse_args()

    token = os.getenv("LEAKRADAR_TOKEN", "")
    if not token:
        print("ERROR LEAKRADAR_TOKEN is not set")
        return 2
    # dry_run False is safe here: approved=False means auto_unlock is not sent,
    # so this call cannot bill whatever the flag says.
    client = LeakRadarClient(token=token, dry_run=False)

    if args.probe:
        # WHY: /profile/raw/unlocked-parts lists the paid entry with `seq: None`,
        # which HINTS that a point unlocks the whole entry rather than one block --
        # and the cost preview is quoted for the whole file, which points the same
        # way. A hint is not a fact, and the difference is large: our asset appears
        # in blocks 4, 10 and 16 of this file, so it is either one point or three.
        #
        # Asking costs nothing: without auto_unlock the call returns a block only
        # if it is already paid for, and 4xx means it is not.
        print("\n  Probing which blocks are FREE (no auto_unlock is ever sent):")
        free, locked = [], []
        for raw_seq in args.probe.split(","):
            raw_seq = raw_seq.strip()
            if not raw_seq:
                continue
            try:
                probe = client.raw_part(args.container, args.entry_path, int(raw_seq))
            except (LeakRadarError, ValueError) as exc:
                locked.append(raw_seq)
                print(f"    seq {raw_seq:>6}  LOCKED    {str(exc)[:80]}")
                continue
            body = probe.get("text") or probe.get("content") or ""
            free.append(raw_seq)
            print(f"    seq {raw_seq:>6}  FREE      {len(body)} characters")
        print(f"\n  free {len(free)}   locked {len(locked)}   "
              f"points spent {client.points_spent}")
        if free and not locked:
            print("  Every probed block is free, so ONE point unlocked the whole entry.")
            print("  All of your hits in this file cost one point in total, not one each.")
        elif free and locked:
            print("  Some blocks are free and some are not, so a point unlocks ONE BLOCK.")
            print("  Each hit in this file costs its own point.")
        elif not free:
            print("  Nothing is free: this entry has not been paid for yet.")
        print()
        return 0

    try:
        part = client.raw_part(args.container, args.entry_path, args.seq)
    except LeakRadarError as exc:
        print(f"\nERROR could not read the part: {exc}")
        print("  If this is a 4xx, the part is still LOCKED -- this tool never")
        print("  unlocks. Pay for it once with:")
        print("    python tools/unlock_once.py --container ... --entry-path ... "
              "--seq ... --yes-spend-one-point\n")
        return 1
    if client.points_spent:
        print(f"\nWARNING this call billed {client.points_spent} point(s); it should "
              "never bill. Report this.\n")

    text = part.get("text") or part.get("content") or ""
    if not text:
        print("\nThe part carries no text. Fields present: "
              f"{sorted(part)}\n")
        return 1

    lines = text.splitlines()
    print(f"\n  characters   {len(text)}")
    print(f"  lines        {len(lines)}")
    print(f"  censored     {part.get('censored')}")
    print(f"  offset       {part.get('offset')}   trim_overlap "
          f"{part.get('trim_overlap')}   overlap_chars {part.get('overlap_chars')}")

    # Is it labelled, or delimited?
    labelled = [line for line in lines if LABEL_RE.match(line)]
    print(f"\n  lines starting with a known label: {len(labelled)} "
          f"({100 * len(labelled) // max(1, len(lines))}%)")
    if labelled:
        label_counts = Counter(LABEL_RE.match(line).group(1).lower() for line in labelled)
        print(f"  labels seen: {dict(label_counts.most_common(12))}")

    counts = {}
    for char, name in DELIMITERS.items():
        per_line = [line.count(char) for line in lines if line.strip()]
        if per_line:
            counts[name] = (char, sum(per_line) / len(per_line))
    if counts:
        print("\n  average occurrences per non-empty line:")
        for name, (_char, average) in sorted(counts.items(), key=lambda kv: -kv[1][1]):
            print(f"    {name:10} {average:.2f}")
    dominant = max(counts.items(), key=lambda kv: kv[1][1])[1][0] if counts else None

    lengths = sorted(len(line) for line in lines if line.strip())
    if lengths:
        print(f"\n  line length: min {lengths[0]}  median "
              f"{lengths[len(lengths) // 2]}  max {lengths[-1]}")

    # Blank-line separated stanzas are the usual stealer layout.
    blanks = sum(1 for line in lines if not line.strip())
    print(f"  blank lines: {blanks} "
          f"-> {'stanza-separated' if blanks > len(lines) // 20 else 'no clear stanzas'}")

    if not args.match:
        print("\n  Pass --match <your monitored value> to see the lines that mention it.\n")
        return 0

    hits = [index for index, line in enumerate(lines)
            if args.match.lower() in line.lower()]
    print(f"\n  lines mentioning {args.match}: {len(hits)}")
    if not hits:
        print("    None in THIS part. The match may be in another seq of the same")
        print("    entry, or in an overlap region that was trimmed.\n")
        return 1

    print("\n  SHAPE of each match and its stanza (values replaced by <kind:length>;")
    print("  only your own monitored value is shown literally):")
    for hit in hits[: args.max_matches]:
        low = max(0, hit - args.context)
        high = min(len(lines), hit + args.context + 1)
        print(f"\n    --- line {hit} of this part "
              f"(stanza {low}..{high - 1}) ---")
        for index in range(low, high):
            marker = ">>" if index == hit else "  "
            rendered = skeleton(lines[index], args.match, dominant)
            print(f"    {marker} {index:5} {rendered[:150]}")
    if len(hits) > args.max_matches:
        print(f"\n    ... and {len(hits) - args.max_matches} more match(es)")
    print("\n  Nothing above is a credential. Send this output as-is; it is safe.\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
