#!/usr/bin/env python3
"""Check notifications without waiting for a leak to arrive.

    python tools/notify_test.py              # what is configured, and a preview
    python tools/notify_test.py --send       # send one real test message
    python tools/notify_test.py --pending    # findings that WOULD notify
    python tools/notify_test.py --backlog    # notify the existing urgent ones

WHY A TOOL AND NOT JUST "WAIT AND SEE"
--------------------------------------
A notifier is only trusted once it has been seen to work, and the natural way
to test it - wait for a real urgent finding - means the first time you learn
the channel is misconfigured is the time you needed it.

--backlog exists because the hook runs during processing, so the 166 findings
already stored never passed through it. Without this, turning notifications on
means they only ever cover what arrives next.

Every path respects the same dedupe and hourly cap as the live hook, so a
backlog run cannot flood a phone and cannot double-send something already
announced.
"""

from __future__ import annotations

import argparse
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from app.notify import Notifier, build_message, configured_channels  # noqa: E402


def connect():
    from pymongo import MongoClient
    uri = os.environ.get("MONGO_URI")
    if not uri:
        return None
    return MongoClient(uri, serverSelectionTimeoutMS=8000)[os.environ.get("MONGO_DB", "osint")]


SAMPLE = {
    "id": "test-notification",
    "title": "رسالة اختبار من منصة الرصد — لا يوجد تسريب",
    "source": "platform-test",
    "observed_at": "—",
    "risk": {"matched_assets": ["example.test"]},
    "assessment": {"handling_priority": "urgent", "technical_severity": "high",
                   "asset_applicability": "confirmed", "information_type": "credential_pair"},
}


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--send", action="store_true", help="send one real test message")
    parser.add_argument("--pending", action="store_true", help="list findings that would notify")
    parser.add_argument("--backlog", action="store_true", help="notify existing findings not yet announced")
    parser.add_argument("--limit", type=int, default=20)
    args = parser.parse_args()

    channels = configured_channels()
    print(f"channels configured : {', '.join(channels) if channels else 'NONE'}")
    if not channels:
        print()
        print("  Nothing is configured, so nothing can be sent. Add ONE of these to .env:")
        print("    TELEGRAM_BOT_TOKEN=...   and   TELEGRAM_CHAT_ID=...     (simplest)")
        print("    SLACK_WEBHOOK_URL=https://hooks.slack.com/...")
        print("    ALERT_WEBHOOK_URL=https://your-endpoint")
        print("  then:  .\\scripts\\start.ps1 leak")

    db = connect()
    notifier = Notifier(db=db)
    print(f"notifies on         : {', '.join(notifier.on)}")
    print(f"hourly cap          : {notifier.hourly_cap}")
    print(f"sent in the last hour: {notifier.sent_last_hour()}")
    print()
    print("--- what a message looks like ---")
    print(build_message(SAMPLE, notifier.base_url))
    print("---------------------------------")

    if args.pending or args.backlog:
        if db is None:
            print("\nMONGO_URI is not set - run this inside the pipeline container.")
            return 2
        query = {"assessment.handling_priority": {"$in": list(notifier.on)}}
        rows = list(db.events.find(query, {"id": 1, "title": 1, "assessment": 1, "risk": 1,
                                           "source": 1, "observed_at": 1}).limit(args.limit))
        total = db.events.count_documents(query)
        already = sum(1 for r in rows if notifier.already_sent(str(r.get("id"))))
        print(f"\nfindings at a notifying priority: {total}")
        print(f"  of the first {len(rows)}: {already} already announced, {len(rows) - already} not")
        for r in rows:
            mark = "sent" if notifier.already_sent(str(r.get("id"))) else "NEW "
            print(f"  [{mark}] {str(r.get('title',''))[:70]}")

        if args.backlog:
            print("\nsending the ones not yet announced...")
            sent = sum(1 for r in rows if notifier.notify(r))
            print(f"delivered: {sent}")

    if args.send:
        print("\nsending one test message...")
        delivered = notifier.deliver(build_message(SAMPLE, notifier.base_url))
        if delivered:
            print(f"delivered to: {', '.join(delivered)}")
        else:
            print("NOT delivered. Either no channel is configured, or the channel rejected it.")
            print("The URL and token are never logged, so check them in .env by hand.")
            return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
