#!/usr/bin/env python3
"""Report what OpenCTI knows: version, connectors, entity counts.

Called by scripts/verify_platform.ps1. Kept in a file rather than passed to
`python -c` so that quotes survive PowerShell and docker exec.

    python tools/platform_status.py
"""

from __future__ import annotations

import os
import sys


def main() -> int:
    url = os.getenv("OPENCTI_URL", "http://opencti:8080")
    token = os.getenv("OPENCTI_TOKEN", "")
    if not token:
        print("ERROR OPENCTI_TOKEN is not set")
        return 2

    try:
        from pycti import OpenCTIApiClient

        api = OpenCTIApiClient(url, token, ssl_verify=False, log_level="error")
    except Exception as exc:  # noqa: BLE001
        print(f"ERROR cannot reach OpenCTI at {url}: {exc}")
        return 2

    try:
        about = api.query("query { about { version } }")
        print(f"VERSION {about['data']['about']['version']}")
    except Exception as exc:  # noqa: BLE001
        print(f"ERROR version query failed: {exc}")
        return 2

    try:
        connectors = api.query(
            "query { connectors { id name active connector_type } }"
        )["data"]["connectors"]
        for connector in connectors:
            state = "active" if connector.get("active") else "inactive"
            print(f"CONNECTOR {state} {connector.get('connector_type')} {connector.get('name')}")
    except Exception as exc:  # noqa: BLE001
        print(f"ERROR connector query failed: {exc}")

    for label, accessor in (
        ("reports", "report"),
        ("indicators", "indicator"),
        ("observables", "stix_cyber_observable"),
    ):
        try:
            items = getattr(api, accessor).list(first=500) or []
            print(f"COUNT {label} {len(items)}")
        except Exception as exc:  # noqa: BLE001
            print(f"COUNT {label} error {exc}")

    return 0


if __name__ == "__main__":
    sys.exit(main())
