#!/usr/bin/env python3
"""Trace the approval chain link by link and say exactly where it stops.

    python tools/why_no_unlock.py

SPENDS NOTHING. Every call here is a read; the one probe it makes is the free
form (`approved=False`), which cannot bill.

WHY THIS TOOL
-------------
A report was labelled `unlock-approved`. The watcher started cleanly, logged
"label query verified", and then did nothing - no spend, no evidence, no error.
Silence is the worst diagnostic output there is: it is identical for "no work
to do", "cannot see the work", and "saw it and quietly gave up".

verify_can_see_labels() was written against exactly this risk. Its docstring
says a renamed filter key "would return an empty list forever, and the watcher
would look healthy while silently ignoring every approval". But the probe only
catches an EXCEPTION, so an empty list passes it. The guard does not guard the
thing it was written for.

This walks the chain instead of guessing:

    1. does OpenCTI hold reports labelled unlock-approved?
    2. does the watcher's own filter find them?
    3. does the report carry a pipeline-event-id external reference?
    4. does that id resolve to a stored event?
    5. does the event carry (container_id, entry_path, seq)?
    6. what does a FREE probe of that part actually return?

The first NO is the answer.
"""

from __future__ import annotations

import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from leakradar.approval_watcher import (  # noqa: E402
    APPROVED_LABEL,
    ApprovalWatcher,
    external_refs,
    label_filter,
    label_filter_for,
)
from leakradar.client import LeakRadarClient, LeakRadarError  # noqa: E402

OK, NO, INFO = "  [OK] ", "  [NO] ", "       "


def main() -> int:
    from pycti import OpenCTIApiClient
    from pymongo import MongoClient

    octi = OpenCTIApiClient(os.getenv("OPENCTI_URL", "http://opencti:8080"),
                            os.getenv("OPENCTI_TOKEN", ""), ssl_verify=False,
                            log_level="error")
    events = MongoClient(os.getenv("MONGO_URI"))[os.getenv("MONGO_DB", "osint")]["events"]

    # Say which copy of this file is actually running.
    #
    # `docker build` replaces an IMAGE; a container created from the previous
    # image keeps running the old code, and `docker exec` runs there. So the
    # md5 of the image can be correct while the md5 executing is not - which
    # looks exactly like "the fix did not work" and cost a full round of
    # rebuild-and-rerun to notice. One line removes the ambiguity: compare it
    # with the md5 you expect, not with the image's.
    import hashlib
    with open(os.path.abspath(__file__), "rb") as handle:
        running = hashlib.md5(handle.read()).hexdigest()
    print(f"\nthis file, as actually running here: {running}")
    print("if that is not the md5 you expect, the CONTAINER is stale, not the")
    print("image: run  .\\scripts\\start.ps1 leak  to recreate it.")

    print(f"\nlooking for reports labelled '{APPROVED_LABEL}'\n")

    # --- 1 & 2: can the watcher's own query see them? ------------------------
    print("1. the watcher's filter (objectLabel eq):")
    try:
        found = octi.stix_domain_object.list(filters=label_filter(APPROVED_LABEL),
                                             first=100) or []
        print(f"{OK if found else NO}returned {len(found)} entit(ies)")
    except Exception as exc:  # noqa: BLE001
        print(f"{NO}the query RAISED: {type(exc).__name__}: {exc}")
        return 1

    if not found:
        # The filter found nothing. Do NOT conclude from a sample: an earlier
        # version of this tool listed the first 200 stix domain objects, found
        # the label on none of them, and reported "the label was not saved".
        # There are thousands of entities (every CVE, malware and country a
        # connector imported), so 200 in arbitrary order proves exactly nothing.
        # That was a wrong answer stated confidently, which is worse than no
        # answer.
        #
        # Instead, go at the specific report three different ways and compare.
        print("\n   the filter found nothing. Narrowing it down properly:\n")

        print("2. the SAME filter, but asking for reports only:")
        try:
            by_report = octi.report.list(filters=label_filter(APPROVED_LABEL),
                                         first=100) or []
            print(f"{OK if by_report else NO}report.list + filter -> {len(by_report)}")
        except Exception as exc:  # noqa: BLE001
            by_report = []
            print(f"{NO}report.list + filter RAISED: {type(exc).__name__}: {exc}")

        print("\n3. the report approve.py can see, found the way approve.py finds it:")
        named = octi.report.list(search="found in leaked file", first=25) or []
        labelled = []
        for report in named:
            labels = report.get("objectLabel") or []
            if isinstance(labels, dict):
                labels = labels.get("edges") or []
            names = []
            for item in labels:
                node = item.get("node", item) if isinstance(item, dict) else {}
                if node.get("value"):
                    names.append(node["value"])
            if APPROVED_LABEL in names:
                labelled.append((report.get("id"), report.get("name", "")[:55], names))
        print(f"{INFO}report.list(search=...) returned {len(named)}; "
              f"{len(labelled)} carry '{APPROVED_LABEL}'")
        for rid, name, names in labelled[:3]:
            print(f"{INFO}  {rid}")
            print(f"{INFO}  {name}")
            print(f"{INFO}  labels: {names}")

        print("\n4. reading that exact report back by id:")
        for rid, _name, _n in labelled[:1]:
            direct = octi.stix_domain_object.read(id=rid) or {}
            labels = direct.get("objectLabel") or []
            if isinstance(labels, dict):
                labels = labels.get("edges") or []
            names = []
            for item in labels:
                node = item.get("node", item) if isinstance(item, dict) else {}
                if node.get("value"):
                    names.append(node["value"])
            print(f"{INFO}stix_domain_object.read -> labels: {names}")
            print(f"{INFO}entity_type: {direct.get('entity_type')}")

        # --- 5: the most likely cause, tested rather than assumed ----------
        # label_filter()'s docstring claims "`objectLabel` is resolved
        # server-side". That was an assumption, never verified. Several
        # OpenCTI versions expect the label's ID in `values`, not its text -
        # and a filter given text where it wants an id matches nothing and
        # says nothing. If the id form works here, that is both the diagnosis
        # and the fix, proven in the same run.
        print("\n5. the same filter, but with the label's ID instead of its text:")
        label_id = ""
        try:
            label_obj = octi.label.read(filters={
                "mode": "and",
                "filters": [{"key": "value", "values": [APPROVED_LABEL]}],
                "filterGroups": [],
            }) or {}
            label_id = label_obj.get("id", "")
        except Exception as exc:  # noqa: BLE001
            print(f"{INFO}could not read the label object: {type(exc).__name__}")
        if not label_id:
            print(f"{NO}no label id found - the label itself may not exist in OpenCTI")
        else:
            print(f"{INFO}label id = {label_id}")
            id_filter = {
                "mode": "and",
                "filters": [{"key": "objectLabel", "values": [label_id],
                             "operator": "eq", "mode": "or"}],
                "filterGroups": [],
            }
            for label_text, fn in (("stix_domain_object.list", octi.stix_domain_object.list),
                                   ("report.list", octi.report.list)):
                try:
                    rows = fn(filters=id_filter, first=100) or []
                    mark = OK if rows else NO
                    print(f"{mark}{label_text} + id filter -> {len(rows)}")
                    if rows:
                        print(f"{INFO}  >>> THIS IS THE FIX: filter by label id, not text")
                except Exception as exc:  # noqa: BLE001
                    print(f"{NO}{label_text} + id filter RAISED: {type(exc).__name__}")

        print("\n--- VERDICT ---")
        if labelled and not found and not by_report:
            print("  The label IS on the report, and NEITHER filtered query finds it.")
            print("  => the 'objectLabel' filter key does not match on this OpenCTI")
            print("     version. The watcher is blind by construction, which is")
            print("     exactly what verify_can_see_labels() was written to catch")
            print("     and cannot, because an empty list raises nothing.")
        elif labelled and by_report:
            print("  report.list + filter WORKS; stix_domain_object.list + filter does")
            print("  not. The watcher is querying the wrong collection.")
        elif not labelled:
            print("  The label is not on any report matching that search. Either it")
            print("  was removed, or indexing has not caught up - wait 30s and re-run.")
        return 1

    # --- 3 onwards: per report ----------------------------------------------
    client = LeakRadarClient(token=os.getenv("LEAKRADAR_TOKEN", ""), dry_run=True)
    for entity in found:
        name = str(entity.get("name", ""))[:70]
        print(f"\n--- {name}")

        refs = external_refs(entity)
        event_id = ""
        for node in refs:
            if node.get("source_name") == "pipeline-event-id":
                event_id = str(node.get("external_id") or "")
        print(f"3. external references: {len(refs)}")
        if not event_id:
            print(f"{NO}no pipeline-event-id reference -> watcher marks it unlock-failed")
            continue
        print(f"{OK}pipeline-event-id = {event_id}")

        event = events.find_one({"id": event_id})
        if not event:
            print(f"{NO}no stored event with that id -> watcher marks it unlock-failed")
            continue
        print(f"{OK}event found in mongo")

        target = ApprovalWatcher._raw_target(event)
        if not target:
            print(f"{NO}no (container_id, entry_path, seq) in meta - not a raw-file hit")
            meta = event.get("meta") or {}
            print(f"{INFO}meta keys: {sorted(meta)[:12]}")
            continue
        container_id, entry_path, seq = target
        print(f"{OK}target: container={container_id} seq={seq}")
        print(f"{INFO}entry_path={entry_path[:70]}")

        # --- 6: the free probe. Cannot bill: approved stays False.
        try:
            probe = client.raw_part(container_id, entry_path, seq)
        except LeakRadarError as exc:
            print(f"{INFO}free probe refused ({exc}) -> the part is locked, 1 POINT to buy")
            continue
        censored = probe.get("censored")
        body = probe.get("text") or probe.get("content") or ""
        print(f"6. free probe: censored={censored!r}  body={len(body)} chars")
        if ApprovalWatcher.part_is_readable(probe):
            print(f"{OK}already readable - the watcher will take it for FREE")
        elif censored:
            print(f"{INFO}censored: locked. Approving costs 1 POINT.")
            print(f"{INFO}body preview (masked): {body[:70]!r}")
        else:
            print(f"{INFO}no body and not flagged censored - 1 POINT to buy")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
