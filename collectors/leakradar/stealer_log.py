"""Turn an unlocked stealer-log block into structured records. Never keeps a password.

WHAT THIS PARSES
----------------
`GET /search/raw/part` returns a block of a stealer log as `text`. The format was
read off the real file with tools/inspect_part.py, not guessed -- 31,297
characters, 1,166 lines, 217 blank-separated stanzas, 74% of lines labelled:

    SOFT: Google [Chrome] Default
    URL: http://198.51.100.7/
    USER: someone
    PASS: hunter2
    <blank>

Label counts in that block: pass 217, soft 217, user 216, url 214 -- so a stanza
usually has all four, and sometimes one is missing. The parser therefore reads
stanzas rather than fixed groups of four lines, and a stanza missing a field is
kept with that field empty instead of shifting the others.

WHY IT RUNS IN THE COLLECTOR AND NOT IN THE PIPELINE
----------------------------------------------------
The block is plain-text passwords, hundreds of them, and only a handful of
stanzas concern us. The platform's rule is that a password never reaches an
event, the MinIO archive, the dead-letter queue or a log line.

If the block were published for the pipeline to parse, it would be sitting in
RabbitMQ and then written to the archive -- and nothing in redaction.py caught a
field named `text`, because the secret is in the VALUE, not the key. So parsing
happens HERE, in the process that already holds the plaintext, and only
structured records leave: url, username, whether a password existed, and how
weak it was. The block itself is never published.

The records this produces have `url` and `username`, which is exactly the shape
the existing credential normalizer reads. No new pipeline mapping is needed --
an unlocked raw part becomes ordinary credential events.
"""

from __future__ import annotations

import re
from typing import Any

# Field labels, mapped to our names. Read off the real file; aliases are included
# for the variants other stealer families use, because the next archive will not
# necessarily be from the same builder.
LABELS: dict[str, str] = {
    "soft": "software", "software": "software", "browser": "software",
    "profile": "software", "app": "software",
    "url": "url", "host": "url", "hostname": "url", "site": "url",
    "user": "username", "username": "username", "usr": "username",
    "login": "username", "email": "username",
    "pass": "password", "password": "password", "pwd": "password",
}

LABEL_RE = re.compile(rf"^\s*({'|'.join(sorted(LABELS, key=len, reverse=True))})"
                      r"\s*[:=]\s*(.*)$", re.IGNORECASE)

# A password's strength on LeakRadar's own 0-4 scale, so a parsed credential
# scores the same way an API-provided one does. Deliberately crude: it is a
# triage signal, not a password audit, and it is computed and then the value is
# dropped -- never stored, never logged, never returned.
def password_strength(password: str) -> int:
    if not password:
        return 0
    length = len(password)
    classes = sum(bool(re.search(pattern, password)) for pattern in
                  (r"[a-z]", r"[A-Z]", r"\d", r"[^A-Za-z0-9]"))
    if length <= 4:
        return 0            # trivially guessable whatever it contains
    if length <= 7:
        return 1 if classes <= 2 else 2
    if length <= 11:
        return 2 if classes <= 2 else 3
    return 3 if classes <= 2 else 4


def _host_of(url: str) -> str:
    host = str(url or "").split("//")[-1].split("/")[0].split("?")[0]
    return host.split("@")[-1].split(":")[0].strip().lower()


def parse_stanzas(text: str, include_text: bool = False) -> list[dict[str, Any]]:
    """Every stanza in the block, as dicts. Passwords ARE present here.

    Kept internal on purpose: the only caller is `credentials_matching`, which
    drops the password before returning. Nothing outside this module should hold
    the output of this function.
    """
    stanzas: list[dict[str, Any]] = []
    current: dict[str, Any] = {}
    for line in str(text or "").splitlines():
        if not line.strip():
            if current:
                stanzas.append(current)
                current = {}
            continue
        match = LABEL_RE.match(line)
        if not match:
            if include_text:
                current['_text'] = current.get('_text', '') + line + '\n'
            # An unlabelled line inside a stanza: kept as a count only, so a
            # format change shows up as a number rather than being invisible.
            current["_unlabelled"] = current.get("_unlabelled", 0) + 1
            continue
        field = LABELS[match.group(1).lower()]
        value = match.group(2).strip()
        # A repeated label means the previous stanza ended without a blank line.
        if field in current:
            stanzas.append(current)
            current = {}
        current[field] = value
        if include_text:
            current['_text'] = current.get('_text', '') + line + '\n'
    if current:
        stanzas.append(current)
    return stanzas


def matches_asset(stanza: dict, needle: str) -> bool:
    from platform_common.classification import normalize_value, classify
    try:
        try:
            kind, value = 'ip', normalize_value('ip', needle)
        except ValueError:
            kind, value = 'domain', normalize_value('domain', needle)
        event = {'observables': [{'type': 'url', 'value': stanza.get('url', '')},
                                 {'type': 'email-addr', 'value': stanza.get('username', '')}]}
        return bool(classify(event, [{'id': 'match', 'kind': kind, 'value': value,
                                     'include_subdomains': True}], [])['asset_ids'])
    except ValueError:
        # An exact monitored email is supported; never match software or passwords.
        return '@' in needle and stanza.get('username', '').casefold() == needle.casefold()


def parse_ulp_lines(text: str, include_text: bool = False) -> list[dict[str, Any]]:
    """One record per line of a ULP combolist: `url:username:password`.

    A SECOND FORMAT, FOUND THE HARD WAY
    -----------------------------------
    Not every raw file is a stealer log. LeakRadar also serves entries whose
    file_name reads `DUMP ULP 23.09.2026 Base34 1.txt`, and inspect_part
    describes them unmistakably: 0% of lines carry a SOFT/URL/USER/PASS label,
    no blank lines separate stanzas, and there are ~3 colons per line.
    parse_stanzas() finds nothing in those, so a real match came back as "no
    match" - the content was there and we could not read it.

    One record per line, colon separated. The URL contains colons of its own
    (`https://`, and a port), so the split is from the RIGHT: last field is the
    password, the one before it the username, everything left of those is the
    URL. Splitting from the left would take `https` as the URL.

    Android entries look like `android://<token>@com.package/` and have no
    usable host; they are kept, because the username may still be a monitored
    address.

    Passwords ARE present here, exactly as in parse_stanzas, and the same rule
    applies: only the encrypted evidence store may ever hold this.
    """
    records: list[dict[str, Any]] = []
    for line in str(text or "").splitlines():
        stripped = line.strip()
        if not stripped or stripped.count(":") < 2:
            continue
        head, _, password = stripped.rpartition(":")
        url, _, username = head.rpartition(":")
        if not url or not username:
            continue
        record: dict[str, Any] = {"url": url, "username": username, "password": password}
        if include_text:
            record["_text"] = line + "\n"
        records.append(record)
    return records


def looks_like_ulp(text: str) -> bool:
    """Decide the format from the text, not from the file name.

    A file name is a hint, not a guarantee: `DUMP ULP ...` could be anything and
    a stealer log can be named anything. Labels are the real signal - if almost
    no line starts with one and most lines carry two or more colons, it is a
    combolist.
    """
    lines = [ln for ln in str(text or "").splitlines() if ln.strip()]
    if not lines:
        return False
    labelled = sum(1 for ln in lines if LABEL_RE.match(ln))
    colonish = sum(1 for ln in lines if ln.count(":") >= 2)
    return labelled < len(lines) * 0.05 and colonish > len(lines) * 0.5


def block_format(text: str) -> str:
    """'ulp' or 'stanzas'. One decision, made in one place."""
    return "ulp" if looks_like_ulp(text) else "stanzas"


def parse_block(text: str, include_text: bool = False) -> tuple[list[dict], str]:
    """Parse with whichever parser fits, and say which one was used.

    EVERY caller must come through here.

    The format dispatch existed, but only in matching_evidence(). The other two
    readers of a block - summarize_block() and credentials_matching() - called
    parse_stanzas() unconditionally. So a combolist was parsed three different
    ways in one pass, and the two that mattered got nothing.

    What that looked like in production, on a block bought with a real point:

        stanzas=1  stanzas_with_password=0  unlabelled_lines=408
        matched=0
        "our asset is not named in any stanza of this block"

    The asset WAS named - at line 147 of 408, in a line reading
    `http://<ip>:<user>@<host>:<pass>`. 401 of the 408 lines were
    `url:user:pass`, and parse_ulp_lines() - which has existed the whole time -
    reads them correctly. The dispatch simply was not wired to the callers that
    decide whether anything gets published.

    Stanzas remain the default: a combolist is parsed only when the text does
    not look like stanzas AT ALL. The fallback is deliberately not "stanzas
    found nothing" - an empty result from a real stealer log means the asset is
    not in it, and re-reading that as a combolist would invent matches out of
    coincidental colons.
    """
    if looks_like_ulp(text):
        return parse_ulp_lines(text, include_text=include_text), "ulp"
    return parse_stanzas(text, include_text=include_text), "stanzas"


def matching_evidence(text: str, needle: str) -> dict[int, dict]:
    """Records in this block concerning `needle`, in whichever format it is."""
    parsed, _format = parse_block(text, include_text=True)
    return {i: record for i, record in enumerate(parsed) if matches_asset(record, needle)}


def credentials_matching(text: str, needle: str) -> list[dict[str, Any]]:
    """The stanzas that mention `needle`, as records with NO password in them.

    `needle` is the monitored asset. Matching on it is what keeps this to the few
    stanzas that concern us -- the block held 217 stanzas and 4 of them named the
    asset, so publishing all of them would bury the finding under other people's
    problems and archive hundreds of credentials we have no business keeping.

    Each record carries: url, username, software, is_email, has_password,
    password_strength, password_length. NOT the password.
    """
    needle = str(needle or "").strip()
    if not needle:
        return []
    out: list[dict[str, Any]] = []
    parsed, _format = parse_block(text)
    for index, stanza in enumerate(parsed):
        if not matches_asset(stanza, needle):
            continue
        password = str(stanza.get("password") or "")
        username = str(stanza.get("username") or "")
        url = str(stanza.get("url") or "")
        out.append({
            "url": url,
            "username": username,
            "is_email": "@" in username,
            "software": str(stanza.get("software") or ""),
            "has_password": bool(password),
            # The length is kept and the value is not: 'a 2-character password on
            # our own host' is the whole point of triaging this, and it cannot be
            # said without the length.
            "password_length": len(password),
            "password_strength": password_strength(password),
            "stanza_index": index,
            "matched_on": needle,
            "host": _host_of(url),
            "unlabelled_lines": stanza.get("_unlabelled", 0),
        })
    return out


def summarize_block(text: str) -> dict[str, Any]:
    """Counts only -- safe to log. Says whether a block parsed at all.

    A block that yields zero stanzas means the format changed, and without this
    that shows up as "no credentials found", which reads like good news.
    """
    lines = str(text or "").splitlines()
    stanzas, detected = parse_block(text)
    with_password = sum(1 for s in stanzas if s.get("password"))
    with_url = sum(1 for s in stanzas if s.get("url"))
    return {
        "characters": len(text or ""),
        "lines": len(lines),
        # Which parser ran. Without this, "stanzas=1" on a 408-line combolist
        # looks like a thin file rather than the wrong parser.
        "format": detected,
        "stanzas": len(stanzas),
        "stanzas_with_password": with_password,
        "stanzas_with_url": with_url,
        "unlabelled_lines": sum(s.get("_unlabelled", 0) for s in stanzas),
        # The honest "did this parse" signal. Counting stanzas was not one:
        # parse_stanzas() returns ONE junk stanza for a whole unlabelled file,
        # so `if not stanzas` never fired and the format-change alarm it was
        # written to raise stayed silent on exactly the block that needed it.
        "parsed_usefully": bool(with_url or any(s.get("username") for s in stanzas)),
    }
