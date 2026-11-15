#!/usr/bin/env python3
"""Put the `unlock-approved` label on a report, from the command line.

    # what is there, and what each one would cost -- reads only
    docker exec osint-lab-leakradar-approval-1 python tools/approve.py \
        --search "All Passwords.txt"

    # approve one of them
    docker exec osint-lab-leakradar-approval-1 python tools/approve.py \
        --search "All Passwords.txt" --pick 1 --yes

    # take it back
    docker exec osint-lab-leakradar-approval-1 python tools/approve.py \
        --search "All Passwords.txt" --pick 1 --remove

WHY A TOOL FOR A LABEL
----------------------
Adding the label IS the approval -- it is the one human decision in this
platform, and on a locked entry it spends a point. Doing it by clicking is fine,
but where the control sits moves between OpenCTI versions, and a spend should not
depend on finding the right pencil icon.

This does the same thing the UI does, through the same API the watcher reads, and
it prints what each report will cost BEFORE asking. `--yes` is required; without
it nothing is written.

It never unlocks anything itself. It sets a label; the approval watcher does the
rest on its next pass, within the ceiling and the rules it already has.
"""

from __future__ import annotations

import argparse
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from leakradar.approval_watcher import (  # noqa: E402
    APPROVED_LABEL,
    DEFAULT_LEDGER,
    DONE_LABEL,
    DRY_RUN_LABEL,
    ApprovalWatcher,
    external_refs,
    SpendLedger,
    label_filter,
)
from leakradar.client import LeakRadarClient, LeakRadarError  # noqa: E402


def labels_of(entity: dict) -> list[str]:
    edges = (entity.get("objectLabel") or [])
    if isinstance(edges, dict):
        edges = edges.get("edges") or []
    out = []
    for item in edges:
        node = item.get("node", item) if isinstance(item, dict) else {}
        value = node.get("value")
        if value:
            out.append(str(value))
    return out


def event_of(entity: dict, events) -> dict | None:
    """Find the pipeline event behind an OpenCTI report.

    externalReferences comes back as a PLAIN LIST here, not as
    {"edges": [{"node": ...}]}. Assuming the connection shape raised
    AttributeError: 'list' object has no attribute 'get' and killed the tool
    before it could approve anything - so this path had never once run against
    the real response.

    Both shapes are accepted, the same way labels_of() a few lines above
    already does it. OpenCTI returns one or the other depending on how the
    field is selected, and a tool that gates spending must not fall over on
    the difference.
    """
    for node in external_refs(entity):
        if not isinstance(node, dict):
            continue
        if node.get("source_name") == "pipeline-event-id":
            return events(str(node.get("external_id") or ""))
    return None


def cost_of(event: dict | None, ledger: SpendLedger, client: LeakRadarClient) -> str:
    """What approving this report would cost, without spending anything."""
    if not event:
        return "UNKNOWN - no stored event; the watcher will mark it unlock-failed"
    target = ApprovalWatcher._raw_target(event)
    if target:
        container_id, entry_path, seq = target
        key = ApprovalWatcher._entry_key(container_id, entry_path, seq)
        previous = ledger.get(key) or ledger.get(
            str((event.get("meta") or {}).get("leakradar_id") or ""))
        if previous and previous.get("state") in ("committed", "done"):
            return "FREE - this entry is already paid for (ledger)"
        try:
            # Cannot bill: auto_unlock is not sent without approval.
            probe = client.raw_part(container_id, entry_path, seq)
        except LeakRadarError:
            return "1 POINT - this entry is locked"
        if ApprovalWatcher.part_is_readable(probe):
            return "FREE - the provider already serves this exact part"
        if probe.get("censored"):
            # This printed FREE against all 25 reports. A censored body has
            # text in it, so "has text" read as "is unlocked" - and approving
            # on that reading would have spent a point per report while the
            # tool said each was free.
            return "1 POINT - the provider returns this part censored"
        return "1 POINT - this part is locked"
    run_id, search, _is_email, aim = ApprovalWatcher._unlock_target(event)
    if not run_id or aim == "none":
        return "REFUSED - the watcher cannot aim at one record; nothing is spent"
    return f"1 POINT - credential unlock in run {run_id}, aim {aim}"


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__,
                                     formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--search", required=True, help="text in the report name")
    parser.add_argument("--pick", type=int,
                        help="the number of the report to act on, from the listing")
    parser.add_argument("--yes", action="store_true", help="required to change anything")
    parser.add_argument("--remove", action="store_true",
                        help="take the label off instead of putting it on")
    parser.add_argument("--limit", type=int, default=25)
    args = parser.parse_args()

    octi_token = os.getenv("OPENCTI_TOKEN", "")
    token = os.getenv("LEAKRADAR_TOKEN", "")
    if not octi_token:
        print("ERROR OPENCTI_TOKEN is not set")
        return 2

    from pycti import OpenCTIApiClient
    from pymongo import MongoClient

    octi = OpenCTIApiClient(os.getenv("OPENCTI_URL", "http://opencti:8080"),
                            octi_token, ssl_verify=False, log_level="error")
    mongo = MongoClient(os.getenv("MONGO_URI", "mongodb://mongo:27017"))
    events_col = mongo[os.getenv("MONGO_DB", "osint")]["events"]
    ledger = SpendLedger(os.getenv("LEAKRADAR_LEDGER", DEFAULT_LEDGER))
    client = LeakRadarClient(token=token, dry_run=True) if token else None

    try:
        reports = octi.report.list(search=args.search, first=args.limit) or []
    except Exception as exc:  # noqa: BLE001
        print(f"ERROR could not query OpenCTI: {exc}")
        return 2

    matching = [r for r in reports if args.search.lower() in str(r.get("name", "")).lower()]
    if not matching:
        print(f"\nNo report whose name contains {args.search!r}.\n")
        return 1

    print(f"\n{len(matching)} report(s) matching {args.search!r}:\n")
    for index, report in enumerate(matching, 1):
        names = labels_of(report)
        state = ""
        if APPROVED_LABEL in names:
            state = "  [ALREADY APPROVED - the watcher will act on it]"
        elif DONE_LABEL in names:
            state = "  [already unlocked]"
        elif DRY_RUN_LABEL in names:
            state = "  [rehearsed only]"
        print(f"  {index:2}. {str(report.get('name'))[:74]}{state}")
        print(f"      labels: {names or '(none)'}")
        if client:
            event = event_of(report, lambda i: events_col.find_one({"id": i}))
            print(f"      cost if approved: {cost_of(event, ledger, client)}")

    if args.pick is None:
        print(f"\n  Nothing was changed. Add --pick N --yes to "
              f"{'remove' if args.remove else 'add'} '{APPROVED_LABEL}'.\n")
        return 0
    if not 1 <= args.pick <= len(matching):
        print(f"\nERROR --pick must be between 1 and {len(matching)}\n")
        return 2

    chosen = matching[args.pick - 1]
    action = "remove" if args.remove else "add"
    if not args.yes:
        print(f"\n  Would {action} '{APPROVED_LABEL}' on: {chosen.get('name')}")
        print("  Nothing was changed. Add --yes to do it.\n")
        return 0

    try:
        if args.remove:
            octi.stix_domain_object.remove_label(id=chosen["id"], label_name=APPROVED_LABEL)
        else:
            octi.label.read_or_create_unchecked(value=APPROVED_LABEL, color="#f59e0b")
            octi.stix_domain_object.add_label(id=chosen["id"], label_name=APPROVED_LABEL)
    except Exception as exc:  # noqa: BLE001
        print(f"\nERROR could not {action} the label: {exc}\n")
        return 2

    print(f"\n  '{APPROVED_LABEL}' {'removed from' if args.remove else 'added to'}: "
          f"{chosen.get('name')}")
    if not args.remove:
        print("\n  The approval watcher picks it up on its next pass (<=120s). Watch it:")
        print("    docker logs osint-lab-leakradar-approval-1 --tail 40\n")
    else:
        print()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
