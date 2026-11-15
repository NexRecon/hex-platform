#!/usr/bin/env python3
"""Will the platform actually protect the assets you think it protects?

    python tools/preflight_assets.py
    python tools/preflight_assets.py --lab-mode off    # what changes if you switch

WHY THIS EXISTS
---------------
Every filter in this platform drops things SILENTLY and for good reasons: lab
mode keeps real-world data out of a test rig, private addresses are not useful
indicators, and a handful of placeholder domains are noise. Each rule is
correct on its own.

Together they mean an asset can sit in the config looking configured, and quietly
match nothing. Fifteen monitored IPs can turn into fifteen entries that protect
nothing, with no error anywhere -- the leak still arrives, scores as a stranger's
problem, and gets buried under things that matter less.

So this asks the real functions -- the same ones the running pipeline calls, not
a copy of their logic -- what verdict each of your assets would actually get,
and prints the reason when the answer is "dropped".

Run it before a first real test, and again whenever assets change.
"""

from __future__ import annotations

import argparse
import ipaddress
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from app.config import PipelineConfig  # noqa: E402
from app.validator import (  # noqa: E402
    NOISE_DOMAINS,
    is_format_valid,
    keep_ip,
    set_lab_mode,
    validate_observable,
)

OK, DROP = "OK", "DROP"

# The observable type each asset kind becomes once a leak mentions it. The
# verdict has to be asked of the same function the pipeline calls, or this tool
# becomes a second implementation of the rules that drifts from the first --
# and a preflight check that disagrees with reality is worse than none.
AS_OBSERVABLE = {"ips": "ipv4", "domains": "domain", "emails": "email"}


# RFC 5737 / RFC 3849: reserved for documentation and examples. Python reports
# these as "private", which they are not — they are simply not real addresses.
# Saying "internal" about one would send someone hunting for a host that does
# not exist.
DOC_RANGES = [
    ipaddress.ip_network(n) for n in
    ("192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24", "2001:db8::/32")
]


def _why_not_routable(value: str) -> str:
    try:
        parsed = ipaddress.ip_address(value)
    except ValueError:
        return "not a valid IP address"
    if any(parsed in network for network in DOC_RANGES):
        return ("documentation range (RFC 5737/3849) — a placeholder address, not a "
                "real host; fine for lab tests, meaningless as a real asset")
    if parsed.is_loopback:
        return "loopback address — never appears in a leak"
    if parsed.is_private:
        return ("private/internal address — dropped during extraction, so it can never "
                "match; monitor the public address that fronts the service instead")
    return "not a routable public address"


def verdict(kind: str, value: str, lab_mode: bool) -> tuple[str, str]:
    observable_type = AS_OBSERVABLE[kind]
    clean = value.strip().lstrip("*.").rstrip(".")

    if kind == "ips":
        try:
            parsed = ipaddress.ip_address(clean.split("/", 1)[0])
            observable_type = "ipv6" if parsed.version == 6 else "ipv4"
            clean = str(parsed)
        except ValueError:
            return DROP, "not a valid IP address"

    # TWO gates, not one. An indicator has to survive EXTRACTION (keep_ip, when
    # it is found in free text) and then VALIDATION. They disagree for private
    # addresses: validate_observable accepts 10.0.0.7, keep_ip does not -- so
    # such an address passes validation and still never becomes an observable,
    # and an asset that never appears as an observable can never be matched.
    # Checking only the looser gate would report it as protected.
    if kind == "ips" and not keep_ip(clean):
        if lab_mode:
            return DROP, ("LAB_MODE is on — only 192.0.2.x / 198.51.100.x / "
                          "203.0.113.x are accepted")
        return DROP, _why_not_routable(clean)

    if validate_observable(observable_type, clean):
        return OK, ""

    # It was refused. Say WHY, in the order the pipeline decides.
    well_formed = is_format_valid(observable_type, clean)
    if not well_formed:
        if kind == "domains" and clean.lower() in NOISE_DOMAINS:
            return DROP, f"'{clean}' is on the noise list (placeholder domain)"
        if kind == "emails" and clean.split("@")[-1].lower() in NOISE_DOMAINS:
            return DROP, f"the domain '{clean.split('@')[-1]}' is on the noise list"
        return DROP, f"not a well-formed {observable_type}"

    if lab_mode:
        if kind == "ips":
            return DROP, ("LAB_MODE is on — only 192.0.2.x / 198.51.100.x / "
                          "203.0.113.x are accepted")
        return DROP, "LAB_MODE is on — only .example / .test names are accepted"

    if kind == "ips":
        try:
            if ipaddress.ip_address(clean).is_private:
                return DROP, "private/internal address — never published as an indicator"
        except ValueError:
            pass
    return DROP, "rejected by the validator"
# brands / keywords / cves are matched as text and are not filtered at all.
UNFILTERED = ("brands", "keywords", "cves")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__,
                                     formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--assets", default=os.getenv("ASSETS_FILE", "config/assets.json"))
    parser.add_argument("--lab-mode", choices=("on", "off"), default=None,
                        help="test a setting without changing anything")
    args = parser.parse_args()

    config = PipelineConfig()
    object.__setattr__(config, "assets_file", args.assets)
    assets = config.load_assets()

    lab_mode = config.lab_mode if args.lab_mode is None else (args.lab_mode == "on")
    set_lab_mode(lab_mode)

    source = "the current LAB_MODE setting" if args.lab_mode is None else f"LAB_MODE={args.lab_mode}"
    print(f"\nChecking assets from {args.assets} (+ any assets.*.json beside it)")
    print(f"Using {source}: LAB_MODE={'on' if lab_mode else 'off'}\n")

    total = sum(len(v) for v in assets.values() if isinstance(v, list))
    if total == 0:
        print("  No assets configured. Nothing will ever match, every leak will score")
        print("  low, and the automatic unlock rule can never fire.\n")
        return 1

    dropped: list[tuple[str, str, str]] = []
    kept = 0

    for kind in AS_OBSERVABLE:
        values = [v for v in assets.get(kind, []) if str(v).strip()]
        if not values:
            continue
        print(f"{kind} ({len(values)})")
        for value in values:
            result, reason = verdict(kind, str(value), lab_mode)
            if result == OK:
                kept += 1
                print(f"   ok    {value}")
            else:
                dropped.append((kind, str(value), reason))
                print(f"   DROP  {value}")
                print(f"         -> {reason}")
        print()

    for kind in UNFILTERED:
        values = assets.get(kind) or []
        if values:
            kept += len(values)
            print(f"{kind} ({len(values)}) — matched as text, never filtered")
            for value in values:
                print(f"   ok    {value}")
            print()

    print("-" * 66)
    print(f"  will match: {kept}     will be silently dropped: {len(dropped)}")

    if dropped:
        print("\n  These assets are configured but protect nothing:\n")
        for kind, value, reason in dropped:
            print(f"    {value}  ({kind})")
            print(f"        {reason}")

        if lab_mode:
            print("\n  Most of these are LAB_MODE. It is on to keep a test rig free of")
            print("  real-world data, which is right until the day you want real data.")
            print("  To see what changes without changing anything:")
            print("      python tools/preflight_assets.py --lab-mode off")

        if any("private" in r for _, _, r in dropped):
            print("\n  The private addresses are a different matter. An internal IP is not")
            print("  an indicator anyone can act on, and publishing one to OpenCTI leaks")
            print("  your internal layout. Monitor the public address that fronts the")
            print("  service instead.")
        return 1

    print("\n  Every configured asset would be matched. Nothing is silently dropped.\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
