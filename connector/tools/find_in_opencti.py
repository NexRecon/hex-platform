#!/usr/bin/env python3
"""Ask OpenCTI whether an event actually landed.

Used by scripts/verify_platform.ps1 as the last link in the chain check: the
pipeline says it published, the connector says it sent — this confirms OpenCTI
really holds the result.

    python tools/find_in_opencti.py <marker>          # reports whose name contains the marker
    python tools/find_in_opencti.py <marker> --wait 30

Exit code 0 = found, 1 = not found, 2 = could not reach OpenCTI.
"""

from __future__ import annotations

import os
import sys
import time


def main() -> int:
    args = [a for a in sys.argv[1:] if not a.startswith("--")]
    if not args:
        print("usage: find_in_opencti.py <marker> [--wait SECONDS]")
        return 2
    marker = args[0]

    wait_seconds = 0
    if "--wait" in sys.argv:
        idx = sys.argv.index("--wait")
        if idx + 1 < len(sys.argv):
            try:
                wait_seconds = int(sys.argv[idx + 1])
            except ValueError:
                wait_seconds = 30

    url = os.getenv("OPENCTI_URL", "http://opencti:8080")
    token = os.getenv("OPENCTI_TOKEN", "")
    if not token:
        print("OPENCTI_TOKEN is not set")
        return 2

    try:
        from pycti import OpenCTIApiClient

        api = OpenCTIApiClient(url, token, ssl_verify=False, log_level="error")
    except Exception as exc:  # noqa: BLE001
        print(f"cannot reach OpenCTI at {url}: {exc}")
        return 2

    deadline = time.time() + wait_seconds
    attempt = 0
    while True:
        attempt += 1
        try:
            reports = api.report.list(search=marker, first=25) or []
            indicators = api.indicator.list(search=marker, first=25) or []
        except Exception as exc:  # noqa: BLE001
            print(f"query failed: {exc}")
            return 2

        matching = [r for r in reports if _report_contains(r, marker)]
        if matching:
            print(f"found in OpenCTI after {attempt} attempt(s):")
            for report in matching:
                print(f"  report    : {report.get('name')}")
                print(f"              score={report.get('x_opencti_score')} "
                      f"confidence={report.get('confidence')} "
                      f"published={report.get('published')}")
            if indicators:
                print(f"  indicators: {len(indicators)} matching")
            _explain_score(api, matching[0])
            return 0

        if time.time() >= deadline:
            print(f"not found in OpenCTI (searched for '{marker}', {attempt} attempt(s))")
            if reports:
                print(f"  note: {len(reports)} report(s) matched the search but not the marker")
            return 1

        time.sleep(3)


def _explain_score(api, report: dict) -> None:
    """Say whether the risk score really reached OpenCTI, or only looks missing.

    `report.list()` printing score=None has two completely different causes and
    they need opposite fixes:

      1. pycti's list query does not ASK for x_opencti_score, so the field is
         absent from the result while the report carries it. Nothing is wrong.
      2. OpenCTI did not store the score at all, so sorting and filtering
         reports by risk -- the whole point of scoring them -- does not work.

    Guessing between the two is how a dashboard gets built on a field that is
    not there. A single read by id settles it, so this asks.
    """
    report_id = report.get("id")
    if not report_id:
        return
    try:
        full = api.report.read(id=report_id) or {}
    except Exception as exc:  # noqa: BLE001
        print(f"\n  could not re-read the report to check its score: {exc}")
        return

    score = full.get("x_opencti_score")
    print("\n  score check (read by id, not from the list query):")
    if score is None:
        print("    x_opencti_score is ABSENT on the stored report.")
        print("    The connector sends it as a STIX custom property on the Report, so")
        print("    OpenCTI is not keeping it -- reports cannot be sorted or filtered by")
        print("    risk until that is fixed. The risk IS still readable two other ways:")
        print("    the 'risk:<level>' label, and the 'Why this score' lines in the")
        print("    description.")
    else:
        print(f"    x_opencti_score = {score} -- the score IS stored.")
        print("    The list query simply does not return the field; nothing is wrong.")
    labels = full.get("objectLabel") or []
    names = [str(item.get("value")) for item in labels if isinstance(item, dict)]
    risk_labels = [name for name in names if name.startswith("risk:")]
    print(f"    labels on the report: {names[:12] or '(none)'}")
    if risk_labels:
        print(f"    risk label present: {risk_labels} -- usable for filtering either way")
    else:
        print("    NO risk: label either -- then nothing on this report carries the risk.")

    # WHERE THE NUMBER LIVES, if not on the report.
    #
    # The connector sets x_opencti_score on the observable and the indicator as
    # well as the report. If OpenCTI keeps it there, a dashboard can be built on
    # the numeric score after all -- pivoting from the indicator rather than the
    # report -- and "the score is missing" would be the wrong conclusion to draw
    # from the report alone. So this asks instead of assuming.
    _explain_indicator_score(api, report)


def _explain_indicator_score(api, report: dict) -> None:
    refs = report.get("objects") or report.get("objectsIds") or []
    print("\n  where the numeric score lives:")
    checked = 0
    for entry in refs if isinstance(refs, list) else []:
        entity_id = entry.get("id") if isinstance(entry, dict) else entry
        if not entity_id or checked >= 4:
            continue
        for kind, reader in (("indicator", getattr(api, "indicator", None)),
                             ("observable", getattr(api, "stix_cyber_observable", None))):
            if reader is None:
                continue
            try:
                found = reader.read(id=entity_id)
            except Exception:  # noqa: BLE001
                continue
            if not found:
                continue
            checked += 1
            score = found.get("x_opencti_score")
            name = found.get("name") or found.get("observable_value") or entity_id
            print(f"    {kind:11} {str(name)[:44]:46} score={score}")
            break
    if not checked:
        print("    could not read any referenced indicator or observable from this report.")
        print("    Then filter and sort by the risk:<level> LABEL, which is present.")
    else:
        print("    If a score shows above, build the dashboard on the INDICATOR score and")
        print("    the report's risk: label. Reports in OpenCTI have no score of their own;")
        print("    that is a modelling fact, not a bug to fix in the connector.")


def _report_contains(report: dict, marker: str) -> bool:
    """Match the marker where an analyst would find it in OpenCTI.

    OpenCTI's full-text search can find a report by its description or an
    external reference even when the report title is human-friendly and does
    not contain the observable.  The old name-only check turned those valid
    results into a false "not found".
    """
    parts = [
        report.get("name") or "",
        report.get("description") or "",
        report.get("id") or "",
    ]
    for reference in report.get("external_references") or []:
        if isinstance(reference, dict):
            parts.extend(
                str(reference.get(key) or "")
                for key in ("source_name", "external_id", "url")
            )
    haystack = "\n".join(str(part) for part in parts)
    return marker.casefold() in haystack.casefold()


if __name__ == "__main__":
    sys.exit(main())
