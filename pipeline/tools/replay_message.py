#!/usr/bin/env python3
"""Run real collector messages through the real pipeline, without RabbitMQ.

    docker exec -i osint-lab-pipeline-service-1 python tools/replay_message.py -
    docker exec osint-lab-pipeline-service-1 python tools/replay_message.py --sample raw_files
    ... --verbose      print every scoring reason

Reads a JSON message, or an array of them, from a file or from stdin (`-`) and
runs the exact path a consumed message takes:

    validate_raw -> normalize -> validate_event -> enrich -> risk -> is_publishable

and prints, per message, whether it would reach OpenCTI and with what score.
Nothing is consumed, published, stored or dead-lettered.

WHY THIS EXISTS
---------------
The unit tests prove the normalizer handles a shape someone typed into a test
file. They cannot prove it handles the shape the API is returning today -- and
on this project that gap has already cost a rewrite: the whole LeakRadar
mapping was written for credential records while every run on the live account
is `raw_files`, which it could not read at all. Every failure of that kind was
silent: healthy container, clean logs, empty dashboard.

Chained with the collector's previewer, this closes the loop against live data:

    docker exec osint-lab-leakradar-collector-1 python tools/preview_messages.py --json \
      | docker exec -i osint-lab-pipeline-service-1 python tools/replay_message.py -

Real API -> real collector code -> real normalizer -> real assets -> real score,
across two images, spending nothing. `--sample` uses a captured record instead,
so the pipeline half can be checked even when the account has nothing new.
"""

from __future__ import annotations

import argparse
import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from app.config import PipelineConfig  # noqa: E402
from app.dedup import compute_hash  # noqa: E402
from app.enrichment import enrich  # noqa: E402
from app.normalizer import normalize  # noqa: E402
from app.risk_engine import RiskEngine  # noqa: E402
from app.validator import is_publishable, validate_event, validate_raw  # noqa: E402

# Captured from run 204997 on the live account with collectors/tools/inspect_run.py.
# Kept here so the pipeline half is checkable with no network and no token.
SAMPLES = {
    "raw_files": {
        "source": "leakradar",
        "dataset": "raw_files",
        "id": "215414:dump.bin/RU_ISlM5_22.09.2026_23-08-31/All Passwords.txt:4",
        "item_type": "raw",
        "container_id": 215414,
        "entry_path": "dump.bin/RU_ISlM5_22.09.2026_23-08-31/All Passwords.txt",
        "seq": 4,
        "ingested_at": "2026-09-27T04:23:51.822Z",
        "notification_run_id": "204997",
        "notification_id": 14919,
        "notification_value": "REPLACE_WITH_A_MONITORED_ASSET",
    },
    "credential": {
        "source": "leakradar",
        "dataset": "stealer_logs",
        "id": "lr-sample-1",
        "url": "https://vpn.REPLACE_WITH_A_MONITORED_ASSET/login",
        "username": "someone@REPLACE_WITH_A_MONITORED_ASSET",
        "is_email": True,
        "unlocked": False,
        "category": "employees",
    },
}


def load_messages(source: str) -> list[dict]:
    text = sys.stdin.read() if source == "-" else open(source, encoding="utf-8-sig").read()
    if not text.strip():
        raise ValueError("no input: nothing arrived on stdin")
    data = json.loads(text)
    if isinstance(data, dict):
        return [data]
    if isinstance(data, list):
        return [d for d in data if isinstance(d, dict)]
    raise ValueError(f"expected a JSON object or array, got {type(data).__name__}")


def first_monitored_asset(assets: dict) -> str:
    """Something the risk engine will actually match, for --sample."""
    for key in ("domains", "ips", "emails"):
        values = assets.get(key) or []
        if values:
            return str(values[0])
    return ""


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__,
                                     formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("input", nargs="?", help="a JSON file, or - for stdin")
    parser.add_argument("--sample", choices=sorted(SAMPLES),
                        help="use a captured record instead of reading input")
    parser.add_argument("--verbose", action="store_true", help="print scoring reasons")
    args = parser.parse_args()

    config = PipelineConfig()
    assets = config.load_assets()
    total = sum(len(v) for v in assets.values() if isinstance(v, list))
    if config.asset_errors:
        for problem in config.asset_errors:
            print(f"  WARN asset file problem: {problem}")

    if args.sample:
        asset = first_monitored_asset(assets)
        if not asset:
            print("ERROR no monitored assets are loaded, so a sample cannot be scored.")
            print("      Run: docker exec osint-lab-leakradar-collector-1 "
                  "python tools/sync_assets.py --pull")
            return 2
        raw = json.loads(
            json.dumps(SAMPLES[args.sample]).replace("REPLACE_WITH_A_MONITORED_ASSET", asset)
        )
        messages = [raw]
        print(f"\nsample '{args.sample}' built against the monitored asset {asset!r}")
    elif args.input:
        try:
            messages = load_messages(args.input)
        except (OSError, ValueError, json.JSONDecodeError) as exc:
            print(f"ERROR could not read messages: {exc}")
            return 2
    else:
        parser.error("give an input file, - for stdin, or --sample")
        return 2

    print(f"\n{len(messages)} message(s) to replay against {total} monitored asset(s)\n")
    engine = RiskEngine(assets)
    publishable = 0
    failed = 0
    seen: dict[str, int] = {}

    for index, raw in enumerate(messages, 1):
        try:
            validate_raw(raw)
            event = normalize(raw)
            validate_event(event)
            enrich(event)
            engine.score(event)
        except Exception as exc:  # noqa: BLE001
            # This is the interesting outcome, not a crash: in production this
            # message becomes a dead letter, and here is where that is visible
            # BEFORE it happens in production.
            failed += 1
            print(f"  {index:3}. DEAD LETTER  {type(exc).__name__}: {exc}")
            continue

        digest = compute_hash(event)
        seen[digest] = seen.get(digest, 0) + 1
        ok = is_publishable(event)
        publishable += 1 if ok else 0
        verdict = "-> OpenCTI" if ok else "DROPPED   "
        print(f"  {index:3}. {verdict}  {event.risk.level:8} score={event.risk.score:3} "
              f"{event.event_type:16} {event.title[:70]}")
        print(f"       observables: {', '.join(f'{o.type}={o.value}' for o in event.observables) or '(none)'}")
        if event.risk.matched_assets:
            print(f"       ours: {', '.join(event.risk.matched_assets)}")
        else:
            print("       ours: NOTHING MATCHED -- this will be buried in triage")
        if event.validation_errors:
            print(f"       validation: {'; '.join(event.validation_errors)}")
        if not ok:
            print("       dropped by is_publishable: no valid observable, or nothing of ours")
        if args.verbose:
            for reason in event.risk.reasons:
                print(f"         - {reason}")

    duplicates = sum(count - 1 for count in seen.values())
    print(f"\n  publishable {publishable}/{len(messages)}   "
          f"dead letters {failed}   duplicate fingerprints {duplicates}")
    if failed:
        print("\n  A dead letter here means the same message dead-letters in production.")
    if publishable == 0:
        print("\n  Nothing would reach OpenCTI. Either no message names a monitored asset,")
        print("  or the mapping for this dataset is missing.")
    print()
    return 0 if failed == 0 and publishable else 1


if __name__ == "__main__":
    raise SystemExit(main())
