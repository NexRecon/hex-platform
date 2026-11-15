#!/usr/bin/env python3
"""Show — and optionally fix — the drift between the three asset lists.

    python tools/sync_assets.py                 # report only, changes nothing
    python tools/sync_assets.py --apply-leakradar
    python tools/sync_assets.py --apply-opencti
    python tools/sync_assets.py --apply-all

config/assets.json is the source of truth. This never writes back to it.

Reporting is free and safe to run on a schedule; the --apply flags are the
only things that change anything, and even then nothing is ever DELETED.
"""

from __future__ import annotations

import argparse
import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from leakradar.assets import (  # noqa: E402
    AssetsError,
    LeakRadarAssets,
    OpenCTIAssets,
    load_assets,
)
from leakradar.client import LeakRadarClient, LeakRadarError  # noqa: E402


def default_assets_path() -> str:
    """Where assets.json actually lives, from wherever this was run.

    The generated file has to land in the SAME folder the pipeline reads, or
    the pull succeeds, writes a file nobody loads, and the assets look imported
    while nothing scores differently. Resolving this from the script's own
    location rather than the shell's working directory means the command works
    the same from the repo root, from collectors/, or from inside a container.
    """
    override = os.getenv("ASSETS_FILE")
    if override:
        return override
    here = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))   # collectors/
    root = os.path.dirname(here)                                          # repo root
    for candidate in (os.path.join(root, "pipeline", "config", "assets.json"),
                      os.path.join(here, "config", "assets.json"),
                      "/app/config/assets.json"):
        if os.path.isfile(candidate):
            return candidate
    return os.path.join(root, "pipeline", "config", "assets.json")


def load_dotenv() -> None:
    """Read .env into the environment if it has not been set another way.

    Docker Compose reads .env automatically; a plain `python tools/...` does
    NOT. Without this, putting the token in .env and running the command by
    hand reports "LEAKRADAR_TOKEN is not set" -- which is true, confusing, and
    sends the reader looking for a problem that is not there.

    Values already in the environment win, so an explicitly exported variable
    is never overridden by the file.
    """
    here = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    for candidate in (os.path.join(here, ".env"),
                      os.path.join(os.path.dirname(here), ".env")):
        if not os.path.isfile(candidate):
            continue
        try:
            with open(candidate, encoding="utf-8") as handle:
                for line in handle:
                    line = line.strip()
                    if not line or line.startswith("#") or "=" not in line:
                        continue
                    key, _, value = line.partition("=")
                    key, value = key.strip(), value.strip().strip('"').strip("'")
                    if key and key not in os.environ:
                        os.environ[key] = value
        except OSError:
            pass
        return


def main() -> int:
    load_dotenv()
    parser = argparse.ArgumentParser(description=__doc__,
                                     formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--assets", default=default_assets_path(),
                        help="path to assets.json (the generated file is written beside it)")
    parser.add_argument("--verbose", "-v", action="store_true",
                        help="with --list, dump each monitor's full structure")
    parser.add_argument("--list", action="store_true", dest="list_only",
                        help="just show what LeakRadar is monitoring. Reads nothing "
                             "else, writes nothing, costs nothing.")
    parser.add_argument("--pull", action="store_true",
                        help="import what LeakRadar already monitors into "
                             "assets.leakradar.json (the normal direction)")
    parser.add_argument("--apply-leakradar", action="store_true",
                        help="push missing values from assets.json TO LeakRadar (never deletes)")
    parser.add_argument("--apply-opencti", action="store_true",
                        help="create the assets in OpenCTI and link them to the organization")
    parser.add_argument("--apply-all", action="store_true")
    parser.add_argument("--org", default=os.getenv("COMPANY_NAME", "My Organization"),
                        help="organization name to group the assets under in OpenCTI")
    args = parser.parse_args()

    apply_lr = args.apply_leakradar or args.apply_all
    apply_octi = args.apply_opencti or args.apply_all

    # --list answers one question -- "what is my account actually watching?" --
    # and must not depend on assets.json, which may not exist yet.
    if args.list_only:
        token = os.getenv("LEAKRADAR_TOKEN", "")
        if not token:
            print("\nLEAKRADAR_TOKEN is not set. Generate an API key in the LeakRadar")
            print("dashboard (paid plans only) and put it in .env:\n")
            print("    LEAKRADAR_TOKEN=<your key>\n")
            return 2
        try:
            from leakradar.assets import classify, monitor_value

            client = LeakRadarClient(token=token, dry_run=False)
            monitors = client.notifications()
        except LeakRadarError as exc:
            print(f"\nERROR could not read your monitors: {exc}\n")
            return 2

        if not monitors:
            print("\nYour LeakRadar account has no monitored values configured.\n")
            return 0

        print(f"\nYour LeakRadar account has {len(monitors)} monitor(s):\n")
        print(f"   {'value':38} {'as asset':9} {'type':10} active")
        print("   " + "-" * 70)

        valueless: list[dict] = []
        for item in monitors:
            value = monitor_value(item)
            active = "yes" if item.get("is_active") is not False else "PAUSED"
            if not value:
                # A monitor with no `value` is not a domain -- it is a monitor
                # whose criteria live somewhere else (raw/advanced searches keep
                # them in `filters`). Filing it as a blank domain would put an
                # empty string in the asset list, which matches nothing and
                # hides the fact that this monitor is not covered at all.
                valueless.append(item)
                print(f"   {'(target not readable)':38} {'-':9} "
                      f"{str(item.get('type') or '?'):10} {active}")
                continue
            bucket, normalised = classify(value)
            print(f"   {normalised:38} {bucket:9} {str(item.get('type') or '?'):10} {active}")

        seen: dict[str, int] = {}
        for item in monitors:
            v = monitor_value(item)
            if v:
                seen[classify(v)[1]] = seen.get(classify(v)[1], 0) + 1
        duplicates = {k: n for k, n in seen.items() if n > 1}

        print("\n   'as asset' is how the platform files it — decided by looking at the")
        print("   value, not at LeakRadar's type (it has no 'ip' type, so a monitored")
        print("   IP arrives labelled something else).")

        if duplicates:
            print("\n   Duplicated monitors (same target watched more than once):")
            for value, count in duplicates.items():
                print(f"      {value}  x{count}")
            print("      Each costs a slot in your monitored-asset allowance.")

        if valueless:
            print(f"\n   {len(valueless)} monitor(s) have no readable target — the platform")
            print("   cannot turn these into assets. Run with --verbose to see them.")

        if args.verbose:
            print("\n" + "=" * 72)
            print("   Full structure, so the fields can be mapped properly:")
            print("=" * 72)
            for index, item in enumerate(monitors, 1):
                print(f"\n   --- monitor {index} "
                      f"(type={item.get('type')!r}, value={item.get('value')!r}) ---")
                for key in sorted(item):
                    if key in ("value", "type"):
                        continue
                    shown = item[key]
                    text = json.dumps(shown, ensure_ascii=False) if isinstance(
                        shown, (dict, list)) else repr(shown)
                    if len(text) > 300:
                        text = text[:300] + " ...(truncated)"
                    print(f"       {key:22} {text}")
        print("\n   Nothing was changed. Use --pull to import these.\n")
        return 0

    try:
        assets = load_assets(args.assets)
    except AssetsError as exc:
        print(f"ERROR {exc}")
        return 2

    total = sum(len(v) for v in assets.values())
    print(f"\nassets.json: {total} entry(ies)")
    for key, values in assets.items():
        if values:
            print(f"   {key:9} {len(values):3}  {', '.join(values[:4])}"
                  f"{' ...' if len(values) > 4 else ''}")
    if total == 0:
        print("\n⚠  assets.json is empty. Nothing will ever match, every leak will score low,")
        print("   and the automatic unlock rule can never fire. Fill it in first.")
        return 1

    # --- LeakRadar ------------------------------------------------------
    token = os.getenv("LEAKRADAR_TOKEN", "")
    if not token:
        print("\nLeakRadar: skipped (LEAKRADAR_TOKEN is not set)")
    else:
        try:
            client = LeakRadarClient(token=token, dry_run=False)
            lr = LeakRadarAssets(client)

            if args.pull:
                generated = os.path.join(os.path.dirname(args.assets) or ".",
                                         "assets.leakradar.json")
                pulled = lr.pull(generated)
                print(f"\nPulled from LeakRadar -> {generated}")
                print(f"   domains: {len(pulled['domains'])}   emails: {len(pulled['emails'])}")
                for d in pulled["domains"][:10]:
                    print(f"      - {d}")
                print(f"   ips:     {len(pulled['ips'])}")
                for ip in pulled["ips"][:12]:
                    print(f"      - {ip}")
                print("\n   The running pipeline re-reads this within a minute on its own —")
                print("   no restart needed. Confirm with:")
                print("      docker logs osint-lab-pipeline-service-1 --tail 5")
                print("   and look for: monitored assets reloaded")
                return 0

            report = lr.apply(assets, confirm=apply_lr)

            print(f"\nLeakRadar monitored values")
            print(f"   already monitored : {len(report['in_both'])}")
            missing = report["missing_in_leakradar"]
            extra = report["extra_in_leakradar"]

            if missing:
                print(f"   MISSING           : {len(missing)}")
                for item in missing:
                    print(f"      - {item['value']}  ({item['type']})")
                if not apply_lr:
                    print("      run with --apply-leakradar to add these")
            if extra:
                print(f"   watched but NOT in assets.json: {len(extra)}")
                for item in extra:
                    print(f"      - {item['value']}")
                print("      these produce leaks that arrive but score LOW, because the risk")
                print("      engine has nothing to match them against. Either add them to")
                print("      assets.json, or remove them at LeakRadar. Never removed here.")
            if report.get("applied"):
                print(f"   added now         : {len(report['applied'])}")
        except LeakRadarError as exc:
            print(f"\nLeakRadar: ERROR {exc}")

    # --- OpenCTI --------------------------------------------------------
    octi_token = os.getenv("OPENCTI_TOKEN", "")
    if not octi_token:
        print("\nOpenCTI: skipped (OPENCTI_TOKEN is not set)")
    else:
        try:
            from pycti import OpenCTIApiClient

            api = OpenCTIApiClient(os.getenv("OPENCTI_URL", "http://opencti:8080"),
                                   octi_token, ssl_verify=False, log_level="error")
            result = OpenCTIAssets(api, args.org).sync(assets, confirm=apply_octi)
            print(f"\nOpenCTI  (organization: {args.org})")
            print(f"   assets to represent: {len(result['planned'])}")
            if apply_octi:
                print(f"   created            : {len(result['created'])}")
            else:
                print("   run with --apply-opencti to create them")
        except Exception as exc:  # noqa: BLE001
            print(f"\nOpenCTI: ERROR {exc}")

    if not (apply_lr or apply_octi):
        print("\n(report only — nothing was changed)")
    print()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
