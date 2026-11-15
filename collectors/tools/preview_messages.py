#!/usr/bin/env python3
"""Build the messages a real poll WOULD publish, and print them. Publishes nothing.

    docker exec osint-lab-leakradar-collector-1 python tools/preview_messages.py
    docker exec osint-lab-leakradar-collector-1 python tools/preview_messages.py --json
    ... --run 204997      one specific run
    ... --limit 3         how many messages to show

WHY THIS EXISTS
---------------
Everything between the API and RabbitMQ used to be untestable without spending
a poll and reading logs: the monitor index, the notification_id -> asset
resolution, the message shape. Those are exactly the seams this project keeps
getting bitten in -- green unit tests, green container, and nothing arriving.

This runs the REAL collector code against the REAL account with a publish
function that appends to a list instead of talking to RabbitMQ, so what it
prints is byte-for-byte what would have been sent. State is untouched: a run
previewed here is still unseen and will be published normally on the next poll.

`--json` prints only the messages, so the output can be fed straight into the
pipeline's own normalizer in the other container:

    docker exec osint-lab-leakradar-collector-1 python tools/preview_messages.py --json \
      | docker exec -i osint-lab-pipeline-service-1 python tools/replay_message.py -

That pipe is the end-to-end proof: real API -> real collector -> real
normalizer -> real risk engine, across two images, spending nothing.

Free, read-only. No point is spent: the unlock method is never reachable from
here, and passwords are redacted before anything is printed.
"""

from __future__ import annotations

import argparse
import json
import os
import sys
import tempfile

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from leakradar.client import LeakRadarClient, LeakRadarError  # noqa: E402
from leakradar.collector import LeakRadarCollector, SeenRuns  # noqa: E402
# Shared with every other tool that prints a record -- see redact_log. This tool
# is meant to be safe to paste into a chat or a ticket.
from leakradar.redact_log import NEVER_PRINT, safe_for_log  # noqa: E402


def scrub(message: dict) -> dict:
    return {k: ("<hidden>" if k.lower() in NEVER_PRINT and v else v)
            for k, v in message.items()}


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__,
                                     formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--run", help="preview one run id only")
    parser.add_argument("--limit", type=int, default=5, help="messages to show (default 5)")
    parser.add_argument("--json", action="store_true",
                        help="print only the JSON array, for piping into the pipeline")
    args = parser.parse_args()

    token = os.getenv("LEAKRADAR_TOKEN", "")
    if not token:
        print("ERROR LEAKRADAR_TOKEN is not set", file=sys.stderr)
        return 2

    captured: list[dict] = []
    logs: list[tuple[str, str, dict]] = []

    # dry_run=True belongs here even though nothing on this path can spend: the
    # guarantee should not depend on which methods a future edit calls.
    client = LeakRadarClient(token=token, dry_run=True)

    # A throwaway state file. The real one must not learn about these runs, or
    # previewing would silently stop them ever being published.
    with tempfile.TemporaryDirectory() as tmp:
        collector = LeakRadarCollector(
            client=client,
            publish=lambda message: (captured.append(message), True)[1],
            state=SeenRuns(os.path.join(tmp, "preview.json")),
            logger=lambda level, message, **fields: logs.append((level, message, fields)),
        )
        try:
            collector.refresh_monitor_index(force=True)
            if args.run:
                runs = [r for r in client.notification_runs()
                        if str(r.get("id")) == str(args.run)]
                if not runs:
                    print(f"ERROR no run {args.run} on this account", file=sys.stderr)
                    return 1
                monitored = collector.resolve_monitored_value(runs[0])
                for item in client.run_items(str(args.run)):
                    captured.append(collector._to_message(item, runs[0], monitored))
            else:
                collector.poll_once()
        except LeakRadarError as exc:
            print(f"ERROR {exc}", file=sys.stderr)
            return 2

    if args.json:
        json.dump([scrub(m) for m in captured[: args.limit]], sys.stdout)
        sys.stdout.write("\n")
        return 0 if captured else 1

    print(f"\nmonitor index: {len(collector._monitors)} notification(s) resolved to a value")
    for level, message, fields in logs:
        if level in ("warn", "error"):
            extra = " ".join(f"{k}={v}" for k, v in fields.items() if v)
            print(f"  {level.upper():5} {message} {extra}".rstrip())

    print(f"\n{len(captured)} message(s) would be published "
          f"(nothing was; state untouched; 0 points spent)\n")
    if not captured:
        print("   Every run has already been published on an earlier pass, or every")
        print("   raw_files run was withheld because its monitored asset could not be")
        print("   resolved -- the errors above say which.\n")
        return 1

    for message in captured[: args.limit]:
        value = message.get("notification_value") or "<UNRESOLVED>"
        print(f"   run {message.get('notification_run_id')}  "
              f"dataset={message.get('dataset')}  asset={value}")
        print(f"      {safe_for_log(message)}")
        if not message.get("notification_value"):
            print("      WARNING no monitored value: the pipeline will dead-letter this.")
    if len(captured) > args.limit:
        print(f"\n   ... and {len(captured) - args.limit} more")

    unresolved = sum(1 for m in captured if not m.get("notification_value"))
    print(f"\n   with a resolved asset: {len(captured) - unresolved}/{len(captured)}")
    print("   Pipe --json into the pipeline to see how they score:")
    print("     ... preview_messages.py --json | docker exec -i "
          "osint-lab-pipeline-service-1 python tools/replay_message.py -\n")
    return 0 if unresolved == 0 else 1


if __name__ == "__main__":
    raise SystemExit(main())
