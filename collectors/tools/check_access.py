#!/usr/bin/env python3
"""Can this container actually reach LeakRadar? Answered step by step.

    docker exec osint-lab-leakradar-collector-1 python tools/check_access.py

Four things have to line up, and they fail with very different fixes:

    DNS      the container is on an internal:true network with no route out
    TCP/TLS  a proxy or firewall in the way
    AUTH     the token is wrong, expired, or absent
    PLAN     the account cannot use the API

A bare "Temporary failure in name resolution" names none of those, and sends
you looking at the token when the problem is a docker network.

EVERY REQUEST HERE GOES THROUGH LeakRadarClient, ON PURPOSE.
------------------------------------------------------------
The first version of this file built its own urllib request. It therefore sent
urllib's default User-Agent, which the provider's CDN answers with 403 -- so
the check reported "this account cannot use the API" while the collector, using
the real client, was perfectly able to authenticate. A diagnostic that takes a
different path from production can be wrong in both directions: it can fail on
something that works, and pass on something that does not. So it uses the same
client, the same headers and the same retry policy as the collector.

Free, read-only, spends no points.
"""

from __future__ import annotations

import os
import socket
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from leakradar.client import (  # noqa: E402
    DEFAULT_BASE_URL,
    LeakRadarClient,
    LeakRadarError,
)

HOST = DEFAULT_BASE_URL.split("://", 1)[-1].split("/", 1)[0]


def main() -> int:
    # 1. DNS -----------------------------------------------------------------
    try:
        address = socket.gethostbyname(HOST)
        print(f"  ok    DNS      {HOST} -> {address}")
    except socket.gaierror as exc:
        print(f"  FAIL  DNS      cannot resolve {HOST}: {exc}")
        print()
        print("        This container has no route off the host. The backend and")
        print("        collection networks are internal:true by design. The LeakRadar")
        print("        services need an egress network as well:")
        print()
        print("            networks: [backend, collection, egress]")
        print()
        print("        compose/docker-compose.leakradar.yml declares it. If this still")
        print("        fails, the container predates that change:")
        print("            .\\scripts\\start.ps1 leak")
        return 1

    token = os.getenv("LEAKRADAR_TOKEN", "")
    if not token:
        print("  FAIL  AUTH     LEAKRADAR_TOKEN is empty")
        print("        Add it to .env from LeakRadar: Settings -> API Key")
        return 1

    # dry_run=True is belt and braces: nothing below can spend a point anyway,
    # since only unlock_run() can, and it is never called here.
    client = LeakRadarClient(token=token, dry_run=True)

    # 2. The real path -------------------------------------------------------
    try:
        profile = client.profile()
        print(f"  ok    TCP/TLS  connected to {HOST}")
        print("  ok    AUTH     the token is accepted")
    except LeakRadarError as exc:
        status = getattr(exc, "status", None)
        if status == 401:
            print(f"  ok    TCP/TLS  connected to {HOST}")
            print("  FAIL  AUTH     LeakRadar rejected the token (401)")
            print("        Check LEAKRADAR_TOKEN in .env against Settings -> API Key.")
        elif status == 403:
            print(f"  ok    TCP/TLS  connected to {HOST}")
            print("  FAIL  PLAN     authenticated, but refused (403)")
            print("        The same token working elsewhere points at the CDN rather")
            print("        than the account - check the plan allows API access.")
        else:
            print(f"  FAIL  TCP/TLS  resolved {HOST} but could not use it: {exc}")
            print("        Usually a proxy or firewall between the host and the internet.")
        return 1

    # 3. What the account says ----------------------------------------------
    subscription = profile.get("subscription_points")
    extra = profile.get("extra_points")
    if isinstance(subscription, int) or isinstance(extra, int):
        total = (subscription or 0) + (extra or 0)
        print(f"  ok    POINTS   {total} available "
              f"(subscription {subscription}, extra {extra})")
    else:
        print("  ok    POINTS   the profile does not report a balance")

    # 4. Is there anything waiting? -----------------------------------------
    try:
        monitors = client.notifications()
    except LeakRadarError as exc:
        print(f"  FAIL  MONITORS could not list monitors: {exc}")
        return 1

    active = [m for m in monitors if m.get("is_active") is not False]
    waiting = sum(int(m.get("total_notifications") or 0) for m in monitors)
    print(f"  ok    MONITORS {len(active)} active of {len(monitors)}, "
          f"{waiting} notification(s) recorded against them")

    if not monitors:
        print()
        print("  Reachable, but the account monitors nothing - no leaks can arrive.")
        return 1

    # 5. Is there anything for the collector to actually fetch? --------------
    #
    # `total_notifications` on a monitor counts times it fired. Runs are what
    # the collector reads. They are NOT the same number, and a healthy-looking
    # account with a large notification count can still expose no runs -- which
    # looks exactly like a broken collector from the outside.
    try:
        runs = client.notification_runs()
    except LeakRadarError as exc:
        print(f"  FAIL  RUNS     could not list notification runs: {exc}")
        return 1

    if runs:
        print(f"  ok    RUNS     {len(runs)} notification run(s) available to fetch")
        if "--runs" in sys.argv:
            for run in runs[:10]:
                print(f"          id={run.get('id')} dataset={run.get('dataset')!r} "
                      f"value={run.get('value')!r} at={run.get('timestamp')}")
    else:
        print("  WARN  RUNS     0 notification runs available")
        print()
        print("        The monitors have fired (that is what total_notifications")
        print("        counts), but the API is exposing no runs to fetch, so the")
        print("        collector has nothing to pull. Usually one of:")
        print("          - the runs are older than the window the API returns")
        print("          - the alerts went out by email without producing runs")
        print("          - a plan limit on run history")
        print()
        print("        A free domain search proves data exists regardless:")
        print("            python tools/search_once.py <your-domain>")
        return 1

    print()
    print("  LeakRadar is reachable and the account works.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
