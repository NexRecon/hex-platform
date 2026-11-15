#!/usr/bin/env python3
"""Publish sample collector events into RabbitMQ to exercise the pipeline.

RabbitMQ sits on the internal `backend` network with no published port, so run
this from INSIDE the pipeline container:

    docker compose exec pipeline-service python tools/send_test_event.py
    docker compose exec pipeline-service python tools/send_test_event.py leakradar
    docker compose exec pipeline-service python tools/send_test_event.py leakradar 50
    docker compose exec pipeline-service python tools/send_test_event.py --fresh

--fresh makes every event unique, so a repeat run is not swallowed by dedup.

The sample set follows LAB_MODE (the same env var the service reads): with
LAB_MODE=true it sends lab-safe values only (RFC 5737 + .example/.test), which
is what the pipeline will accept in the lab.
"""

from __future__ import annotations

import json
import os
import sys
import uuid

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from app.config import RabbitConfig, load_config  # noqa: E402

# NOTE: pika is imported inside main(), so run_local_demo.py can borrow the
# sample sets below without needing pika installed.

# --- lab-safe samples (LAB_MODE=true) ---------------------------------------
LAB_SAMPLES: dict[str, dict] = {
    "leakradar": {
        "source": "leakradar",
        "email": "ceo@corp.example.com",
        "username": "jdoe",
        "password": "Summer2026!",
        "domain": "vpn.corp.example.com",
        "breach": "Collection #1",
        "leak_date": "2026-01-15",
        "severity": "high",
        "confidence": 85,
    },
    "ransomwatch": {
        "source": "ransomwatch",
        "group_name": "LockBit",
        "post_title": "Acme Corp",
        "victim_domain": "acme.example",
        "discovered": "2026-02-03 09:12:00",
        "severity": "critical",
    },
    "paste": {
        "source": "paste",
        "title": "dump_2026",
        "content": (
            "acme internal report leaked. hosts 203.0.113.10 and 192.0.2.44, "
            "hash d41d8cd98f00b204e9800998ecf8427e, exploit for CVE-2024-3400, "
            "contact ops@corp.example.com, mirror http://leak.example/dump"
        ),
        "date": "2026-02-11",
    },
    "unknown_source": {
        "source": "some-new-feed",
        "title": "Unmapped source example",
        "body": "reference to bad.test and 198.51.100.7",
    },
    "rejected_real_ioc": {
        # Proves LAB_MODE works: every indicator here is real-world, so the
        # pipeline must drop them all and report 'not lab-safe'.
        "source": "paste",
        "title": "real-world indicators",
        "content": "8.8.8.8, evil-domain.ru, admin@gmail.com",
    },
    "broken": {
        "title": "this message has no source field and must be dead-lettered",
    },
}

# --- production samples (LAB_MODE=false) ------------------------------------
SAMPLES: dict[str, dict] = {
    "leakradar": {
        "source": "leakradar",
        "email": "ceo@acmecorp.com",
        "username": "jdoe",
        "password": "Summer2026!",
        "domain": "vpn.acmecorp.com",
        "breach": "Collection #1",
        "leak_date": "2026-01-15",
        "url": "http://leaks.example.onion/post/91",
        "severity": "high",
        "confidence": 85,
    },
    "ransomwatch": {
        "source": "ransomwatch",
        "group_name": "LockBit",
        "post_title": "Acme Corp",
        "victim_domain": "acmecorp.com",
        "discovered": "2026-02-03 09:12:00",
        "url": "http://lockbitapt2yfbt7lchxejug47kmqvqqxvvjpqkmevv4l3azl3gy6pyd.onion/post/77",
        "severity": "critical",
    },
    "ahmia": {
        "source": "ahmia",
        "title": "Marketplace - databases and access",
        "url": "http://abcdefghij234567.onion/market",
        "description": "Selling RDP access and SQL dumps, fresh combolist, contact admin@darkmail.tk",
        "last_seen": "2026-02-10T14:00:00Z",
    },
    "paste": {
        "source": "paste",
        "title": "dump_2026",
        "content": (
            "acme internal report leaked. hosts 45.33.32.156 and 8.8.8.8, "
            "hash d41d8cd98f00b204e9800998ecf8427e, exploit for CVE-2024-3400, "
            "btc 1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa, contact ops@acmecorp.com"
        ),
        "date": "2026-02-11",
    },
    "unknown_source": {
        "source": "some-new-feed",
        "title": "Unmapped source example",
        "body": "reference to badsite.tk and 45.33.32.156",
    },
    "broken": {
        "title": "this message has no source field and must be dead-lettered",
    },
}


def active_samples() -> tuple[dict[str, dict], str]:
    if load_config().lab_mode:
        return LAB_SAMPLES, "LAB_MODE=true (lab-safe samples)"
    return SAMPLES, "LAB_MODE=false (real-world samples)"


def make_fresh(payload: dict, marker: str) -> dict:
    """Make a sample unique so dedup lets it through.

    Without this, re-running the tool sends events the pipeline has already
    seen, they are correctly dropped as duplicates, and it looks as if nothing
    works. Used by --fresh and by the platform check.
    """
    fresh = json.loads(json.dumps(payload))
    fresh["title"] = f"{fresh.get('title', fresh.get('source', 'event'))} [{marker}]"
    for key in ("email", "username", "domain", "victim_domain", "url"):
        if key in fresh and isinstance(fresh[key], str) and fresh[key]:
            if key == "email" and "@" in fresh[key]:
                local, _, domain = fresh[key].partition("@")
                fresh[key] = f"{local}+{marker}@{domain}"
            elif key in ("domain", "victim_domain"):
                fresh[key] = f"{marker}.{fresh[key]}"
            else:
                fresh[key] = f"{fresh[key]}-{marker}"
    for key in ("content", "body", "description"):
        if key in fresh and isinstance(fresh[key], str):
            fresh[key] = f"{fresh[key]} (run {marker})"
    return fresh


def main() -> int:
    import pika

    config = RabbitConfig()
    samples, mode = active_samples()
    print(f"mode: {mode}")

    args = [a for a in sys.argv[1:] if not a.startswith("-")]
    fresh = "--fresh" in sys.argv
    marker = uuid.uuid4().hex[:8]

    which = args[0] if args else None
    times = int(args[1]) if len(args) > 1 else 1

    if which and which not in samples:
        print(f"unknown sample '{which}'. available: {', '.join(samples)}")
        return 1
    selected = {which: samples[which]} if which else samples

    connection = pika.BlockingConnection(pika.URLParameters(config.url))
    channel = connection.channel()
    channel.exchange_declare(exchange=config.in_exchange, exchange_type="topic", durable=True)

    if fresh:
        print(f"fresh run: every event carries the marker '{marker}' so dedup lets it through")

    sent = 0
    for name, payload in selected.items():
        for _ in range(times):
            body = make_fresh(payload, marker) if fresh else payload
            channel.basic_publish(
                exchange=config.in_exchange,
                routing_key=f"collected.{body.get('source', 'unknown')}",
                body=json.dumps(body).encode("utf-8"),
                properties=pika.BasicProperties(content_type="application/json", delivery_mode=2),
            )
            sent += 1
        print(f"sent: {name} x{times}")

    connection.close()
    print(f"\n{sent} message(s) published to exchange '{config.in_exchange}' on {config.host}")
    print("watch the pipeline:  docker compose logs -f pipeline-service")
    return 0


if __name__ == "__main__":
    sys.exit(main())
