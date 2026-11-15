#!/usr/bin/env python3
"""Run the full processing chain with no infrastructure at all.

Nothing is required — no RabbitMQ, no MongoDB, no MinIO, no Docker. Useful to
see exactly what the pipeline does to a message before you deploy it.

    python tools/run_local_demo.py
"""

from __future__ import annotations

import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from app.config import PipelineConfig  # noqa: E402
from app.logger import setup_logging  # noqa: E402
from app.main import EventProcessor  # noqa: E402
from app.validator import set_lab_mode  # noqa: E402

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__))))
from send_test_event import active_samples  # noqa: E402


class FakeStorage:
    mongo_available = False
    minio_available = False

    def __init__(self) -> None:
        self.saved: list[dict] = []

    def save_event(self, event_dict: dict) -> bool:
        self.saved.append(event_dict)
        return True

    def save_raw(self, *_args) -> str:
        return ""

    def health(self) -> dict:
        return {"mongo": False, "minio": False}


class FakeProducer:
    def __init__(self) -> None:
        self.published: list[dict] = []
        self.dead: list[tuple] = []

    def publish_event(self, event_dict: dict) -> bool:
        self.published.append(event_dict)
        return True

    def publish_dead_letter(self, body: str, reason: str) -> bool:
        self.dead.append((body, reason))
        return True


def main() -> int:
    setup_logging("WARNING", "text", "demo")  # keep the output readable
    config = PipelineConfig()
    object.__setattr__(config, "store_raw", False)
    object.__setattr__(
        config, "assets_file", os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "config", "assets.json")
    )

    set_lab_mode(config.lab_mode)
    samples, mode = active_samples()

    storage, producer = FakeStorage(), FakeProducer()
    processor = EventProcessor(config, storage, producer)

    print("=" * 78)
    print("LOCAL PIPELINE DEMO — no infrastructure needed")
    print(f"mode: {mode}   (set LAB_MODE=true/false to switch)")
    print("=" * 78)

    for name, payload in samples.items():
        print(f"\n--- INPUT: {name} " + "-" * (60 - len(name)))
        print(json.dumps(payload, ensure_ascii=False)[:300])
        before = len(producer.published), len(producer.dead)
        processor.process(payload, json.dumps(payload))
        published = producer.published[before[0]:]
        dead = producer.dead[before[1]:]

        if dead:
            print(f"  -> DEAD-LETTERED: {dead[0][1]}")
            continue
        if not published:
            print("  -> processed but not published (duplicate or filtered)")
            continue

        event = published[0]
        print("  -> OUTPUT:")
        print(f"     event_type : {event['event_type']}")
        print(f"     severity   : {event['severity']}   confidence: {event['confidence']}")
        print(f"     risk       : {event['risk']['score']} ({event['risk']['level']})")
        if event["risk"]["matched_assets"]:
            print(f"     ASSET HIT  : {', '.join(event['risk']['matched_assets'])}")
        print(f"     tags       : {', '.join(event['tags'])}")
        for observable in event["observables"]:
            print(f"     observable : {observable['type']:<12} {observable['value'][:70]}")
        for reason in event["risk"]["reasons"]:
            print(f"     why        : {reason}")

    # Duplicate check: send the first sample again.
    print("\n--- DUPLICATE TEST " + "-" * 58)
    first_key = next(iter(samples))
    count_before = len(producer.published)
    processor.process(samples[first_key], "")
    status = "dropped as duplicate" if len(producer.published) == count_before else "PUBLISHED AGAIN (bug!)"
    print(f"  re-sent '{first_key}' -> {status}")

    print("\n" + "=" * 78)
    print("STATS:", json.dumps(processor.stats))
    print("=" * 78)
    return 0


if __name__ == "__main__":
    sys.exit(main())
