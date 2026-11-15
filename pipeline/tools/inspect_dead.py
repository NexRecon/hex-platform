#!/usr/bin/env python3
"""Look at what is sitting in a dead-letter queue, without consuming it.

Messages are fetched and put straight back, so running this changes nothing.

    python tools/inspect_dead.py                 # pipeline.dead
    python tools/inspect_dead.py connector.dead
    python tools/inspect_dead.py pipeline.dead --purge    # empty it after showing
"""

from __future__ import annotations

import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from app.config import RabbitConfig  # noqa: E402


def main() -> int:
    import pika

    args = [a for a in sys.argv[1:] if not a.startswith("--")]
    purge = "--purge" in sys.argv
    config = RabbitConfig()
    queue = args[0] if args else config.dlq_queue

    connection = pika.BlockingConnection(pika.URLParameters(config.url))
    channel = connection.channel()

    try:
        declared = channel.queue_declare(queue=queue, durable=True, passive=True)
    except Exception:  # noqa: BLE001
        print(f"queue '{queue}' does not exist")
        connection.close()
        return 1

    depth = declared.method.message_count
    print(f"{queue}: {depth} message(s)\n")
    if depth == 0:
        connection.close()
        return 0

    shown = 0
    while shown < min(depth, 25):
        method, properties, body = channel.basic_get(queue=queue, auto_ack=False)
        if method is None:
            break
        shown += 1
        text = body.decode("utf-8", errors="replace")
        reason = ""
        try:
            parsed = json.loads(text)
            reason = parsed.get("reason", "")
            text = parsed.get("body", text)
        except json.JSONDecodeError:
            pass
        if not reason and properties and properties.headers:
            reason = str(properties.headers.get("reason", ""))

        print(f"--- {shown} " + "-" * 60)
        if reason:
            print(f"  reason : {reason}")
        print(f"  body   : {text[:300]}")
        # Put it back: inspecting must not destroy evidence.
        channel.basic_nack(delivery_tag=method.delivery_tag, requeue=True)

    if purge:
        removed = channel.queue_purge(queue=queue)
        print(f"\npurged {queue}")
    else:
        print(f"\nnothing was removed. add --purge to empty '{queue}'.")

    connection.close()
    return 0


if __name__ == "__main__":
    sys.exit(main())
