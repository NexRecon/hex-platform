#!/usr/bin/env python3
"""Fail-closed overlay for the ransomware.live connector's date parsing.

WHY THIS EXISTS
---------------
At tag 6.2.18 the connector parses ransomware.live's dates with a single
hard-coded format:

    created = datetime.strptime(item.get("discovered"), "%Y-%m-%d %H:%M:%S.%f")

The upstream API now returns ISO-8601 with a 'T' separator and an explicit
offset, e.g. '2026-10-03T14:05:35.886097+00:00'. Every record therefore raises

    ValueError: time data '2026-10-03T14:05:35.886097+00:00'
                does not match format '%Y-%m-%d %H:%M:%S.%f'

and because the whole `for item in response_json:` loop sits inside ONE
try/except, the first bad date discards the entire batch. The connector then
logs "No new data to process", stores last_run, and reports a successful run.
Nothing is red. Nothing is imported. The dashboard map stays empty while every
container is healthy - which is why this was invisible until someone counted
the relationships.

WHAT IT CHANGES
---------------
Three strptime call sites (the only three in the file) are routed through a
tolerant parser. Nothing else is touched: no behaviour change, no new
dependency, no network call.

The parser returns a NAIVE datetime normalised to UTC. That is deliberate -
strptime without %z also returned a naive value, and downstream code calls
datetime.timestamp() on it. Returning an aware datetime would silently shift
every timestamp by the container's UTC offset and change which records fall
inside the connector's own 24-hour window.

FAIL-CLOSED
-----------
Patching someone else's source by text substitution is only safe if it refuses
to guess. This script aborts, changing nothing, unless:

  * each of the three anchors appears EXACTLY once (not zero, not twice),
  * the insertion point appears exactly once,
  * the helper is not already present (idempotent re-runs are a no-op),
  * the patched source compiles,
  * the patched helper actually parses both the old and the new format.

A new upstream build that moved any of these lines stops the image build with
a readable message instead of producing a connector that looks patched and is
not. The original file's sha256 is printed so the version patched is on record.

Usage:  python patch_dates.py /opt/connector/lib/ransomConn.py
"""

from __future__ import annotations

import hashlib
import py_compile
import sys
import tempfile
from pathlib import Path

HELPER_MARKER = "_osint_parse_dt"

INSERT_AFTER = "from datetime import datetime"

HELPER = '''

def _osint_parse_dt(value):
    """Parse a ransomware.live timestamp into a naive UTC datetime.

    Installed by connectors-custom/ransomwarelive/patch_dates.py. Upstream
    6.2.18 pinned "%Y-%m-%d %H:%M:%S.%f"; the API now also returns ISO-8601
    with a 'T' and an offset. Naive UTC is returned because that is what the
    original strptime produced and downstream code does arithmetic on it.
    """
    if value is None:
        raise ValueError("ransomware.live record carries no date")
    if isinstance(value, datetime):
        parsed = value
    else:
        text = str(value).strip()
        parsed = None
        try:
            parsed = datetime.fromisoformat(text.replace("Z", "+00:00"))
        except ValueError:
            for _fmt in (
                "%Y-%m-%d %H:%M:%S.%f",
                "%Y-%m-%d %H:%M:%S",
                "%Y-%m-%dT%H:%M:%S.%f",
                "%Y-%m-%dT%H:%M:%S",
            ):
                try:
                    parsed = datetime.strptime(text, _fmt)
                    break
                except ValueError:
                    continue
        if parsed is None:
            # Raise rather than substitute a date: a wrong timestamp would be
            # filed as intelligence. Loud beats plausible.
            raise ValueError(
                "unrecognised ransomware.live date %r" % (value,)
            )
    if parsed.tzinfo is not None:
        parsed = parsed.astimezone(dt.timezone.utc).replace(tzinfo=None)
    return parsed

'''

REPLACEMENTS = [
    (
        'datetime.strptime(item.get("published"), "%Y-%m-%d %H:%M:%S.%f")',
        '_osint_parse_dt(item.get("published"))',
    ),
    (
        'datetime.strptime(item.get("discovered"), "%Y-%m-%d %H:%M:%S.%f")',
        '_osint_parse_dt(item.get("discovered"))',
    ),
    (
        'datetime.strptime(\n'
        '                        item.get("discovered"), "%Y-%m-%d %H:%M:%S.%f"\n'
        '                    )',
        '_osint_parse_dt(item.get("discovered"))',
    ),
]


def fail(message: str) -> None:
    sys.stderr.write("patch_dates: %s\n" % message)
    sys.exit(1)


def self_test(source: str) -> None:
    """Run the installed helper on both formats before accepting the patch.

    Executes only the helper's own namespace, not the connector module, so it
    needs neither pycti nor a network. A patch that compiles but does not
    parse the format that caused the bug is not a fix.
    """
    namespace: dict = {}
    import datetime as _dt

    exec("import datetime as dt\nfrom datetime import datetime\n" + HELPER, namespace)
    parse = namespace[HELPER_MARKER]

    cases = [
        ("2026-10-03 14:05:35.886097", _dt.datetime(2026, 10, 3, 14, 5, 35, 886097)),
        ("2026-10-03T14:05:35.886097+00:00", _dt.datetime(2026, 10, 3, 14, 5, 35, 886097)),
        ("2026-10-03T14:05:35.886097Z", _dt.datetime(2026, 10, 3, 14, 5, 35, 886097)),
        ("2026-10-03 14:05:35", _dt.datetime(2026, 10, 3, 14, 5, 35)),
        # An offset must be converted, not discarded.
        ("2026-10-03T17:05:35+03:00", _dt.datetime(2026, 10, 3, 14, 5, 35)),
    ]
    for text, expected in cases:
        got = parse(text)
        if got != expected:
            fail("self-test failed for %r: got %r want %r" % (text, got, expected))
        if got.tzinfo is not None:
            fail("self-test failed for %r: result must be naive" % (text,))

    for bad in (None, "", "not a date", "03/10/2026"):
        try:
            parse(bad)
        except ValueError:
            continue
        fail("self-test failed: %r should have raised ValueError" % (bad,))


def main() -> int:
    if len(sys.argv) != 2:
        fail("usage: patch_dates.py <path to ransomConn.py>")
    target = Path(sys.argv[1])
    if not target.is_file():
        fail("not a file: %s" % target)

    source = target.read_text(encoding="utf-8")
    digest = hashlib.sha256(source.encode("utf-8")).hexdigest()

    if HELPER_MARKER in source:
        print("patch_dates: already patched (%s), nothing to do" % digest[:12])
        return 0

    if source.count(INSERT_AFTER) != 1:
        fail(
            "insertion point %r appears %d times, expected 1 - upstream import "
            "block changed, rebase this patch" % (INSERT_AFTER, source.count(INSERT_AFTER))
        )

    for anchor, _ in REPLACEMENTS:
        found = source.count(anchor)
        if found != 1:
            fail(
                "anchor appears %d times, expected 1 - upstream changed, rebase "
                "this patch.\n  anchor: %s" % (found, anchor.replace("\n", "\\n"))
            )

    patched = source.replace(INSERT_AFTER, INSERT_AFTER + "\n" + HELPER.strip("\n") + "\n", 1)
    for anchor, replacement in REPLACEMENTS:
        patched = patched.replace(anchor, replacement, 1)

    for anchor, _ in REPLACEMENTS:
        if anchor in patched:
            fail("anchor survived the replacement - refusing to write")

    self_test(patched)

    with tempfile.NamedTemporaryFile("w", suffix=".py", delete=False, encoding="utf-8") as fh:
        fh.write(patched)
        probe = fh.name
    try:
        py_compile.compile(probe, doraise=True)
    except py_compile.PyCompileError as exc:
        fail("patched source does not compile: %s" % exc)
    finally:
        Path(probe).unlink(missing_ok=True)

    target.write_text(patched, encoding="utf-8")
    print(
        "patch_dates: tolerant date parsing installed in %s\n"
        "  original sha256 : %s\n"
        "  patched sha256  : %s\n"
        "  call sites fixed: %d"
        % (
            target,
            digest,
            hashlib.sha256(patched.encode("utf-8")).hexdigest(),
            len(REPLACEMENTS),
        )
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
