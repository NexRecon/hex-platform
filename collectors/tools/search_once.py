#!/usr/bin/env python3
"""Search LeakRadar for one domain and feed the results into the pipeline.

    docker exec osint-lab-leakradar-collector-1 python tools/search_once.py syriantec.com
    ... --category employees          # employees | customers | third_parties | all
    ... --dry-run                     # show what would be published, publish nothing

WHY THIS EXISTS ALONGSIDE THE COLLECTOR
---------------------------------------
The collector waits for notification RUNS. Those are what the API exposes for
"what fired since last time", and an account can have monitors that have fired
many times while exposing no runs to fetch -- older than the retained window,
delivered by email only, or capped by the plan. From the outside that is
indistinguishable from a broken collector.

Searching is a different, unconditional path to the same records, and it is
FREE. So this answers "is there really data, and does my platform handle it?"
without depending on the run history, and gives a way to backfill a domain on
demand.

COSTS NOTHING. Search is free; the records come back locked, exactly as the
collector receives them, and unlocking still needs the approval flow.
"""

from __future__ import annotations

import argparse
import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from leakradar.client import LeakRadarClient, LeakRadarError  # noqa: E402
from leakradar.redact_log import safe_for_log  # noqa: E402

CATEGORIES = ("employees", "customers", "third_parties", "all")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__,
                                     formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("domain")
    parser.add_argument("--category", default="employees", choices=CATEGORIES)
    parser.add_argument("--limit", type=int, default=100)
    parser.add_argument("--dry-run", action="store_true",
                        help="print what would be published and stop")
    args = parser.parse_args()

    token = os.getenv("LEAKRADAR_TOKEN", "")
    if not token:
        print("ERROR LEAKRADAR_TOKEN is not set")
        return 2

    client = LeakRadarClient(token=token, dry_run=True)
    try:
        records = client.search_domain(args.domain, args.category, limit=args.limit)
    except LeakRadarError as exc:
        print(f"ERROR search failed: {exc}")
        return 2

    # The API may ignore its optional limit parameter. Enforce the requested
    # bound locally so a diagnostic run such as --limit 1 really publishes one
    # record rather than an entire search result.
    records = records[: max(args.limit, 0)]

    if not records:
        print(f"\nNo records for {args.domain} in category '{args.category}'.")
        print("Try --category all, or a different domain.\n")
        return 0

    print(f"\n{len(records)} record(s) for {args.domain} ({args.category}):\n")
    for record in records[:10]:
        safe = safe_for_log(record)
        print(f"   {safe.get('username', '?'):34} {safe.get('url', '')[:44]}")
        print(f"      unlocked={safe.get('unlocked')} strength={safe.get('password_strength')} "
              f"has_password={safe.get('has_password')}")
    if len(records) > 10:
        print(f"   ... and {len(records) - 10} more")

    if args.dry_run:
        print("\n--dry-run: nothing was published.\n")
        return 0

    # --- publish into the same exchange the collector uses ------------------
    try:
        import pika
    except ImportError:
        print("\npika is not available here; run this inside the collector container.\n")
        return 2

    params = pika.ConnectionParameters(
        host=os.getenv("RABBITMQ_HOST", "rabbitmq"),
        port=int(os.getenv("RABBITMQ_PORT", "5672")),
        credentials=pika.PlainCredentials(
            os.getenv("RABBITMQ_USER", "guest"), os.getenv("RABBITMQ_PASS", "guest")
        ),
        heartbeat=600,
    )
    exchange = os.getenv("RABBITMQ_OUT_EXCHANGE", "osint.collected")
    connection = pika.BlockingConnection(params)
    channel = connection.channel()
    channel.exchange_declare(exchange=exchange, exchange_type="topic", durable=True)

    sent = 0
    try:
        for record in records:
            message = dict(record)
            message["source"] = "leakradar"
            message.setdefault("dataset", "stealer_logs")
            message.setdefault("category", args.category if args.category != "all" else "")
            # Marks where this came from, so a backfill can be told apart from
            # the collector's own stream when reading events later.
            message["ingest_method"] = "search_once"
            channel.basic_publish(
                exchange=exchange,
                # Match the pipeline's collected.# binding.  A topic key
                # outside that namespace would be accepted by RabbitMQ but
                # dropped because no queue is bound to it.
                routing_key="collected.search",
                body=json.dumps(message, default=str),
                properties=pika.BasicProperties(delivery_mode=2,
                                                content_type="application/json"),
            )
            sent += 1
    finally:
        connection.close()

    print(f"\nPublished {sent} record(s) to {exchange}. No points were spent.")
    print("Watch them arrive:")
    print("    docker logs osint-lab-pipeline-service-1 --tail 5")
    print("Then look in OpenCTI: Analyses -> Reports\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
