#!/usr/bin/env python3
"""Ask LeakRadar for its own API description. Free, read-only, spends nothing.

    docker exec osint-lab-leakradar-collector-1 python tools/api_spec.py
    ... --grep unlock        only paths matching a word
    ... --grep raw
    ... --path /notification_runs/{run_id}/leaks/unlock    full detail for one path
    ... --save /tmp/openapi.json

WHY
---
`POST /notification_runs/{run_id}/leaks/unlock` returned 400 for a raw_files
run. That is consistent with what the account's balance log shows: a raw-file
unlock is recorded as `kind=raw_unlock_part`, while the credential unlock is
`kind=unlock` / `unlock_bulk`. Two different kinds of spend usually means two
different endpoints -- and `leaks/unlock` reads like the credential one.

The next step after that realisation is either to guess a URL or to read the
spec. Guessing is how this integration invented `POST /leaks/{id}/unlock` and
`/profile/unlocked`, neither of which exists, and lost a rewrite to it. So: read
the spec.

The spec is fetched through the normal client, so it works from inside the
container where the network and the token already work, and no endpoint is
called except the spec itself.
"""

from __future__ import annotations

import argparse
import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from leakradar.client import LeakRadarClient, LeakRadarError  # noqa: E402

# Where OpenAPI documents usually live. Tried in order; the first that parses as
# a spec wins. Listed rather than assumed because the provider may serve any of
# them, and a 404 on one says nothing about the others.
SPEC_PATHS = (
    "/openapi.json",
    "/api/openapi.json",
    "/v1/openapi.json",
    "/swagger.json",
    "/docs/openapi.json",
    "/openapi",
)

# Words worth surfacing without being asked: this is the whole reason the tool
# exists, so a run with no arguments should already answer the question.
INTERESTING = ("unlock", "raw", "part", "container", "download", "file")


def fetch_spec(client: LeakRadarClient) -> tuple[str, dict] | tuple[None, None]:
    for path in SPEC_PATHS:
        try:
            data = client._request("GET", path)
        except LeakRadarError as exc:
            print(f"  {path:26} {exc}")
            continue
        if isinstance(data, dict) and ("paths" in data or "openapi" in data
                                      or "swagger" in data):
            print(f"  {path:26} OK -- this is the spec")
            return path, data
        print(f"  {path:26} answered, but is not an OpenAPI document")
    return None, None


def describe_operation(method: str, operation: dict) -> list[str]:
    lines = [f"    {method.upper():6} {operation.get('summary') or ''}".rstrip()]
    for parameter in operation.get("parameters") or []:
        if not isinstance(parameter, dict):
            continue
        required = "required" if parameter.get("required") else "optional"
        schema = parameter.get("schema") or {}
        lines.append(f"        param {parameter.get('name')} "
                     f"({parameter.get('in')}, {required}, {schema.get('type', '?')})")
    request_body = operation.get("requestBody")
    if isinstance(request_body, dict):
        content = request_body.get("content") or {}
        lines.append(f"        body  {sorted(content)} "
                     f"{'required' if request_body.get('required') else 'optional'}")
        for media, media_object in content.items():
            schema = (media_object or {}).get("schema") or {}
            if schema:
                lines.append(f"              {media}: "
                             f"{json.dumps(schema, ensure_ascii=False)[:300]}")
    responses = operation.get("responses") or {}
    if responses:
        lines.append(f"        returns {sorted(responses)}")
    return lines


def called_endpoints() -> dict[str, str]:
    """Every path the client actually requests, found in its source.

    Scanned rather than kept as a list, so an endpoint someone adds next month is
    checked too -- the same reason the routing-key guard scans source.

    Returns {normalised template: 'file:line raw text'}.
    """
    import pathlib
    import re

    root = pathlib.Path(__file__).resolve().parent.parent
    # Matched against the WHOLE FILE, not line by line. The first version of this
    # scan read one line at a time and so silently missed every call formatted
    # across two lines -- including the unlock itself:
    #
    #     result = self._request(
    #         "POST", f"/notification_runs/{...}/leaks/unlock", params
    #     )
    #
    # A guard that skips the one endpoint the guard exists for is worse than no
    # guard, because it reports "everything is fine".
    patterns = (
        # _request("GET", "/x")  /  _request("POST", f"/x/{y}/z")
        re.compile(
            r"""_request\(\s*["'](?:GET|POST|PUT|PATCH|DELETE)["']\s*,\s*f?["'](/[^"']*)["']""",
            re.DOTALL),
        # path = f"/x/{y}"   then   _request("GET", path)
        # Needed because search_domain() builds its path first, so the pattern
        # above skipped it entirely -- and skipped it SILENTLY, which is the part
        # that matters: a guard is allowed to miss something, it is not allowed
        # to report full coverage while missing it. See the count check below.
        re.compile(r"""^\s*path\s*=\s*f?["'](/[^"']*)["']""", re.MULTILINE),
    )
    found: dict[str, str] = {}
    for source in sorted(root.rglob("*.py")):
        if "__pycache__" in source.parts or "tests" in source.parts or "tools" in source.parts:
            continue
        text = source.read_text("utf-8")
        for pattern in patterns:
            for match in pattern.finditer(text):
                line_number = text.count("\n", 0, match.start()) + 1
                found[normalise(match.group(1))] = \
                    f"{source.relative_to(root)}:{line_number}  {match.group(1)}"
    return found


def request_call_count() -> int:
    """How many _request() call sites exist, however their path is written.

    Compared against what the scan could extract, so an endpoint written in a
    shape the patterns do not understand is REPORTED instead of quietly dropped.
    """
    import pathlib
    import re

    root = pathlib.Path(__file__).resolve().parent.parent
    total = 0
    for source in sorted(root.rglob("*.py")):
        if "__pycache__" in source.parts or "tests" in source.parts or "tools" in source.parts:
            continue
        total += len(re.findall(r"self\._request\(", source.read_text("utf-8")))
    return total


def normalise(path: str) -> str:
    """'/a/{urllib.parse.quote(str(x))}/b' and '/a/{a_id}/b' both -> '/a/{}/b'.

    Templates are compared by SHAPE: the spec names its parameters whatever it
    likes, and the code names its variables whatever it likes, so comparing the
    names would report a mismatch on every path that has one.
    """
    import re

    return re.sub(r"\{[^}]*\}", "{}", path)


def matches(code_template: str, spec_path: str) -> bool:
    """Could a request built from this code template hit this spec path?

    A code placeholder may be filled with a LITERAL the spec spells out, so a
    template segment matches both a spec placeholder and a spec literal. This
    was a false positive worth fixing rather than explaining away:

        code: /search/domain/{domain}/{category}
        spec: /search/domain/{domain}/employees

    The code substitutes 'employees' into that second segment, so the request it
    sends is a real path -- but comparing shapes reported it MISSING, next to a
    genuine miss. A checker that cries wolf gets ignored, and then it is no
    longer a checker.
    """
    code_parts = normalise(code_template).strip("/").split("/")
    spec_parts = spec_path.strip("/").split("/")
    if len(code_parts) != len(spec_parts):
        return False
    for mine, theirs in zip(code_parts, spec_parts):
        if mine == "{}" or theirs.startswith("{"):
            continue          # either side is a placeholder: any value fits
        if mine != theirs:
            return False
    return True


def check_endpoints(spec: dict) -> int:
    """Does every endpoint the code calls exist in the spec? Returns failures.

    THIS IS THE CHECK THAT WAS MISSING. The client was built from the spec, then
    drifted: `POST /notification_runs/{run_id}/leaks/unlock` returned 400 on a
    real call, and nothing compared the code's URLs against the document they
    came from. An endpoint that does not exist is not a runtime problem to
    discover with a point -- it is a spelling mistake a script can find.
    """
    spec_paths = {normalise(p): p for p in (spec.get("paths") or {})}
    called = called_endpoints()
    if not called:
        print("\n  Could not find any _request() call to check. The scan pattern no")
        print("  longer matches the client, so this check is not checking anything.")
        return 1

    call_sites = request_call_count()
    print(f"\n  Checking the {len(called)} endpoint(s) this code calls against the spec:")
    if call_sites > len(called):
        print(f"  NOTE: {call_sites} _request() call site(s) exist but only "
              f"{len(called)} path(s) could be read from the source.")
        print("  The difference is NOT checked below -- do not read a clean result as")
        print("  covering every call.")
    print("  " + "-" * 72)
    missing = 0
    for template in sorted(called):
        where = called[template]
        hits = [p for p in spec_paths.values() if matches(template, p)]
        if hits:
            note = "" if template in spec_paths else f"   (spec spells it {hits[0]})"
            print(f"  ok       {template}{note}")
        else:
            missing += 1
            print(f"  MISSING  {template}")
            print(f"           called at {where}")
            head = template.strip("/").split("/")[0]
            near = sorted(p for p in spec_paths.values() if p.strip("/").startswith(head))
            for candidate in near[:8]:
                print(f"           spec has: {candidate}")
            if not near:
                print("           the spec has nothing under that prefix at all")
    if missing:
        print(f"\n  {missing} endpoint(s) do not exist. Every call to one of those fails,")
        print("  and if it is an unlock the failure is indistinguishable from a refusal.")
    else:
        print("\n  Every endpoint the code calls exists in the spec.")
    return missing


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__,
                                     formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--grep", help="only paths containing this word")
    parser.add_argument("--path", help="print full detail for one exact path")
    parser.add_argument("--save", help="write the whole spec to a file")
    parser.add_argument("--all", action="store_true", help="list every path")
    parser.add_argument("--check", action="store_true",
                        help="verify every endpoint this code calls exists in the spec")
    args = parser.parse_args()

    token = os.getenv("LEAKRADAR_TOKEN", "")
    if not token:
        print("ERROR LEAKRADAR_TOKEN is not set")
        return 2
    client = LeakRadarClient(token=token, dry_run=True)

    print("\nLooking for the API description:")
    where, spec = fetch_spec(client)
    if not spec:
        print("\n  No OpenAPI document is served on any of the usual paths.")
        print("  Then the endpoint cannot be read from here. Two ways forward that")
        print("  do not involve guessing a URL:")
        print("    1. Open https://api.leakradar.io/docs or /redoc in a browser --")
        print("       FastAPI serves the interactive docs there even when the JSON")
        print("       is not reachable from a script.")
        print("    2. Unlock one raw part from the LeakRadar web UI with the browser")
        print("       devtools Network tab open, and read the request it sends. Your")
        print("       account already shows 15 such unlocks, so the UI knows the call.\n")
        return 1

    paths = spec.get("paths") or {}
    info = spec.get("info") or {}
    print(f"\n  {info.get('title', 'API')} {info.get('version', '')} "
          f"-- {len(paths)} path(s), from {where}")

    if args.save:
        with open(args.save, "w", encoding="utf-8") as handle:
            json.dump(spec, handle, indent=2, ensure_ascii=False)
        print(f"  saved to {args.save}")

    if args.check:
        return 1 if check_endpoints(spec) else 0

    if args.path:
        operations = paths.get(args.path)
        if not operations:
            print(f"\n  no path {args.path!r} in the spec. Closest matches:")
            for candidate in sorted(paths):
                if any(part in candidate for part in args.path.strip("/").split("/")):
                    print(f"    {candidate}")
            return 1
        print(f"\n  {args.path}")
        for method, operation in operations.items():
            if isinstance(operation, dict):
                for line in describe_operation(method, operation):
                    print(line)
        print()
        return 0

    if args.grep:
        selected = sorted(p for p in paths if args.grep.lower() in p.lower())
        heading = f"paths containing {args.grep!r}"
    elif args.all:
        selected = sorted(paths)
        heading = "every path"
    else:
        selected = sorted(p for p in paths
                          if any(word in p.lower() for word in INTERESTING))
        heading = f"paths mentioning any of {INTERESTING}"

    print(f"\n  {heading}: {len(selected)}")
    print("  " + "-" * 72)
    for path in selected:
        operations = paths[path] or {}
        methods = ",".join(sorted(m.upper() for m in operations
                                  if m.lower() in ("get", "post", "put", "patch", "delete")))
        print(f"  {methods:18} {path}")
        for method, operation in operations.items():
            if isinstance(operation, dict) and operation.get("summary"):
                print(f"                     {method.upper()}: {operation['summary'][:70]}")

    if not selected:
        print("  (none) -- try --all, or --grep with another word")
    else:
        print(f"\n  Full detail for one:  --path '{selected[0]}'")
    print()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
