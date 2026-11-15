#!/usr/bin/env python3
"""Show what STIX a canonical event turns into — no OpenCTI, no RabbitMQ.

    python tools/preview_bundle.py            # a built-in sample event
    python tools/preview_bundle.py event.json # your own event
    python tools/preview_bundle.py event.json --full   # the whole bundle as JSON
"""

from __future__ import annotations

import json
import os
import sys
from collections import Counter

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from app.stix_mapper import StixMapper  # noqa: E402

SAMPLE = {
    "id": "7e246d93-f024-4dcc-b1a8-6e99e054f6cc",
    "source": "leakradar",
    "event_type": "credential_leak",
    "title": "Credential leak: ceo@corp.example.com",
    "description": "Credentials exposed in 'Collection #1'. Password present: yes.",
    "url": "http://leak.example/dump",
    "observables": [
        {"type": "email", "value": "ceo@corp.example.com", "description": "leaked credential", "valid": True},
        {"type": "domain", "value": "vpn.corp.example.com", "description": "affected domain", "valid": True},
        {"type": "username", "value": "jdoe", "description": "leaked account", "valid": True},
        {"type": "ipv4", "value": "203.0.113.10", "description": "", "valid": True},
        {"type": "cve", "value": "CVE-2024-3400", "description": "", "valid": True},
    ],
    "tags": ["credential-leak", "asset-match", "corporate-email", "risk:critical"],
    "severity": "high",
    "confidence": 90,
    "observed_at": "2026-01-15T00:00:00+00:00",
    "risk": {
        "score": 100,
        "level": "critical",
        "matched_assets": ["ceo@corp.example.com", "corp.example.com"],
        "reasons": [
            "severity 'high' = 70",
            "corporate address 'ceo@corp.example.com' exposed",
            "monitored domain 'corp.example.com' appears in the event",
        ],
    },
    "raw_ref": "s3://raw-data/leakradar/2026/01/15/7e246d93.json",
    "validation_errors": [],
}


def main() -> int:
    args = [a for a in sys.argv[1:] if not a.startswith("-")]
    full = "--full" in sys.argv

    if args:
        with open(args[0], "r", encoding="utf-8") as handle:
            event = json.load(handle)
    else:
        event = SAMPLE

    tlp = os.getenv("CONNECTOR_TLP", "amber")
    bundle = StixMapper(tlp=tlp).build_bundle(event)

    if full:
        print(json.dumps(json.loads(bundle), indent=2, ensure_ascii=False))
        return 0

    data = json.loads(bundle)
    print("=" * 74)
    print(f"EVENT  {event.get('source')} / {event.get('event_type')}  ->  STIX 2.1 bundle")
    print(f"TLP    {tlp}")
    print("=" * 74)
    print(f"\n{len(data['objects'])} objects:\n")
    for stix_type, count in Counter(o["type"] for o in data["objects"]).most_common():
        print(f"   {count:>3} x {stix_type}")

    print("\nIndicators:")
    for obj in data["objects"]:
        if obj["type"] == "indicator":
            print(f"   {obj['pattern']}")

    print("\nReport:")
    for obj in data["objects"]:
        if obj["type"] == "report":
            print(f"   name        : {obj['name']}")
            print(f"   type        : {obj['report_types'][0]}")
            print(f"   score       : {obj.get('x_opencti_score')}")
            print(f"   confidence  : {obj.get('confidence')}")
            print(f"   labels      : {', '.join(obj.get('labels', []))}")
            print(f"   object_refs : {len(obj['object_refs'])}")
            print("   description :")
            for line in obj["description"].splitlines():
                print(f"      {line}")

    print("\n(--full يطبع الـ bundle كامل بصيغة JSON)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
