"""LeakRadar — credential leaks from stealer logs, combolists and raw dumps.

Written against the real OpenAPI specification (LeakRadar.io API 1.0.0), not a
guessed shape. See docs/sources/leakradar.md for the field-by-field mapping.

TWO RECORD SHAPES, NOT ONE
--------------------------
This was written for the credential shape and only the credential shape, and
that assumption was wrong on the live account: every notification run there is
`dataset='raw_files'`, whose items carry no credential fields at all. So there
are two mappings, chosen by `dataset`:

  A. CREDENTIAL  (stealer_logs, combolist, databases, dark_web)
        id · url · username · username_masked · password · password_strength
        unlocked · is_email · added_at · status · category
     -> normalize_credential_record()

  B. RAW FILE HIT  (raw_files)
        id · item_type · container_id · entry_path · seq · ingested_at
     -> normalize_raw_file_record()

A raw-file hit says "the string you monitor appears at line N of THIS file
inside THIS leaked archive". It names the file, not the credential -- and,
critically, it carries **no indicator of its own**. The only thing that says
which of our assets matched lives on the notification the run belongs to, which
the collector resolves and attaches as `notification_value`. Without that the
event would have nothing to match against assets.json, so its absence is an
error here rather than a quiet empty event. See docs/sources/leakradar.md.

Two things drive the credential mapping:

1. `url` is the site the credential OPENS, not the site that leaked. A stealer
   log line is "this victim's browser held a password for THIS url". So the
   url and its host are the affected asset, and that is what must be matched
   against config/assets.json.

2. `category` — employees / customers / third_parties — is the business
   distinction. An employee credential for a corporate VPN and a customer
   password for a public shop are not the same incident, and severity says so.

The password itself is never written into the event: only whether one exists
and how weak it is. The raw archive is scrubbed separately (app/redaction.py),
because this normalizer is not the only thing that touches the payload.
"""

from __future__ import annotations

import ipaddress
import re
from typing import Any

from ..schema import CanonicalEvent
from .base import extract_observables, first_of, parse_timestamp
from .registry import register


class LeakRadarShapeError(ValueError):
    """A LeakRadar record carried neither a url nor a username.

    Raised rather than returning an empty event on purpose. Every leak record
    has at least one of the two, so a record with neither means the API shape
    changed underneath us. An empty event would pass validation, carry no
    observable, match no asset, and be dropped by `is_publishable` with a
    clean log line -- i.e. every leak would silently stop arriving and the
    dashboards would just look quiet. Raising sends it to the dead-letter
    queue with a reason attached, where it is visible.
    """

# LeakRadar's dataset -> our event type.
DATASET_TO_EVENT_TYPE = {
    "stealer_logs": "credential_leak",
    "combolist": "credential_leak",
    "databases": "data_leak",
    "raw_files": "data_leak",
    "dark_web": "forum_post",
}

# Who the exposed account belongs to. This is the business question, so it is
# what sets the floor for severity.
CATEGORY_SEVERITY = {
    "employees": "high",        # someone's corporate account is open
    "third_parties": "medium",  # a supplier or partner account
    "customers": "medium",      # a customer account on our service
}

# The remediation state LeakRadar tracks for us.
REMEDIATION_STATES = {"new", "in_progress", "fixed", "accepted_risk"}


def _host_of(url: str) -> str:
    """The host a credential opens, taken out of the url."""
    if not url:
        return ""
    host = url.split("//")[-1].split("/")[0].split("?")[0]
    return host.split("@")[-1].split(":")[0].strip().lower()


# --- shape B: a hit inside a leaked file ------------------------------------

# What the FILE NAME tells us about the exposure. A stealer archive is a folder
# of named files, and the name is the only thing that says what kind of secret
# the hit sits next to: our address on a line of 'All Passwords.txt' is a
# credential exposure, the same address in 'System Info.txt' is reconnaissance.
#
# Matched against the lowercased file name, first hit wins, so the more
# specific entries come first. Severity stops at 'high' on purpose: nothing
# here has been read, so nothing here is confirmed -- 'critical' stays reserved
# for a credential that was actually unlocked and found weak.
RAW_FILE_SIGNALS: tuple[tuple[tuple[str, ...], str, tuple[str, ...]], ...] = (
    (("all passwords", "passwords", "password", "passwd", "login data", "logins",
      "credential", "account"),
     "high", ("credential-leak", "stored-passwords")),
    (("importantautofill", "autofill", "formhistory"),
     "high", ("credential-leak", "autofill-data")),
    (("cookie", "session"),
     "high", ("session-cookies",)),
    (("wallet", "metamask", "exodus", "electrum", "keystore"),
     "high", ("crypto-wallet",)),
    (("token", "discord", "telegram", "steam"),
     "high", ("session-tokens",)),
    (("cc.txt", "cards", "creditcard", "credit card", "bank"),
     "high", ("carding", "payment-cards")),
    (("ftp", "vpn", "rdp", "putty", "winscp", "filezilla", "openvpn", "ssh"),
     "high", ("initial-access", "remote-access")),
    (("history", "bookmark", "download"),
     "medium", ("browser-artifacts",)),
    (("screenshot", "screen.jpg", "screen.png", "desktop"),
     "medium", ("screenshot",)),
    (("userinformation", "information.txt", "system", "machineinfo", "processlist",
      "installedsoftware", "domaindetect", "software"),
     "medium", ("host-profile",)),
)

# Nothing in the name is recognised. The asset is still inside a leaked archive,
# which is worth a human look, but we will not claim to know what the file held.
RAW_FILE_DEFAULT_SEVERITY = "medium"

# Stealer archives name their folders after the grab: 'RU_ISlM5_22.09.2026_23-08-31'.
# A date in a path segment is the cheap, reliable tell that this is a device
# dump rather than a scraped database export.
_STEALER_FOLDER = re.compile(r"\d{1,2}[._-]\d{1,2}[._-]\d{2,4}")


def _path_parts(entry_path: str) -> list[str]:
    """An archive path split up, whichever separator the archive used."""
    cleaned = str(entry_path or "").replace("\\", "/").strip().rstrip("/")
    return [part.strip() for part in cleaned.split("/") if part.strip()]


def _file_name_of(entry_path: str) -> str:
    """The leaf of an archive path."""
    parts = _path_parts(entry_path)
    return parts[-1] if parts else ""


def _signal_scope(entry_path: str) -> str:
    """The part of the path whose wording is allowed to set severity.

    The file's own name plus the folder holding it, lowercased -- and nothing
    above that. Stealer archives keep the meaning in either place: the name
    says it in 'All Passwords.txt', the folder says it in 'Cookies/chrome.txt',
    where the leaf alone is just a browser name and would be read as unknown.

    The segments further up are excluded deliberately: they are the container's
    random hex name and the grab folder, neither of which describes the data,
    and widening the scope to them only invites a false reading of severity
    from a machine name that happens to contain a keyword.
    """
    parts = _path_parts(entry_path)
    return "/".join(parts[-2:]).lower()


def _observable_type_of(value: str) -> str:
    """Which kind of indicator a monitored value is, BY LOOKING AT IT.

    The same reasoning as collectors/leakradar/assets.py:classify() -- and
    deliberately a second implementation rather than an import, because the
    pipeline must not depend on the collectors package. The two are pinned
    together by a test, not by a shared module.

    LeakRadar has no 'ip' notification type, so a monitored IP address arrives
    typed as 'raw' or 'advanced'. Trusting the source's label would file it as a
    domain, where the risk engine would never match it against `ips` and every
    leak about that host would score as a stranger's problem.
    """
    text = str(value or "").strip()
    if "@" in text:
        return "email"
    try:
        address = ipaddress.ip_address(text.split("/", 1)[0])
    except ValueError:
        return "domain"
    return "ipv4" if address.version == 4 else "ipv6"


def normalize_raw_file_record(raw: dict[str, Any]) -> CanonicalEvent:
    """A monitored string found inside a file in a leaked archive.

    The item gives us WHERE (container, path, line). The collector gives us
    WHAT of ours matched, as `notification_value`. Both are needed: without the
    value there is no indicator, and an event with no indicator matches no
    asset, scores as noise and is dropped by `is_publishable` -- the exact
    silent failure LeakRadarShapeError exists to prevent.
    """
    value = first_of(raw, "notification_value", "monitored_value", "value")
    if not value:
        raise LeakRadarShapeError(
            "leakradar raw_files record carries no monitored value, so it has no "
            "indicator at all: the collector could not resolve notification_id "
            f"{raw.get('notification_id')!r} of run "
            f"{raw.get('notification_run_id')!r} to a monitored asset. "
            f"keys present: {sorted(raw.keys())}"
        )

    entry_path = first_of(raw, "entry_path", "path", "file_path")
    file_name = _file_name_of(entry_path)
    lowered = _signal_scope(entry_path)
    seq = raw.get("seq")
    # Read straight from the record, not through first_of(), which stringifies:
    # the API returns an integer here, and a meta field that silently changes
    # type would never compare equal to the id anything else is holding.
    container_id = raw.get("container_id", raw.get("container"))

    event = CanonicalEvent(source="leakradar", event_type="data_leak")

    # The asset is the indicator. This is the whole point of the resolution
    # step: the item itself mentions nothing of ours by name.
    event.add_observable(
        _observable_type_of(value), value,
        "monitored asset found inside a leaked file",
    )
    # The archive's file name is pivotable in its own right -- the same name
    # recurring across unrelated hits is how a stealer family gets recognised.
    if file_name:
        event.add_observable("file_name", file_name, "file inside the leaked archive")

    # --- what the file name says ------------------------------------------
    severity = RAW_FILE_DEFAULT_SEVERITY
    signal_tags: tuple[str, ...] = ()
    for needles, sev, tags in RAW_FILE_SIGNALS:
        if any(needle in lowered for needle in needles):
            severity, signal_tags = sev, tags
            break
    event.severity = first_of(raw, "severity", default=severity)

    # Locked by construction: this path never spends a point, so the hit is
    # LeakRadar's assertion that our string is in that file, unverified by us.
    event.confidence = int(raw.get("confidence") or 70)
    event.observed_at = parse_timestamp(
        first_of(raw, "ingested_at", "added_at", "published_at", "sent_at", "date")
    )

    # --- title: what a human reads in the triage queue --------------------
    # `seq` is a BLOCK index, not a line number. That was read wrong at first and
    # the titles said "entry 4", which reads as "the 4th credential" -- an
    # unlocked part turned out to be a ~31 KB chunk of the file holding around
    # 217 credential stanzas, with our asset named in several of them. Calling it
    # a block is the honest description and stops an analyst counting hits.
    #
    # The number stays in the title because dedup keys on the title: three hits
    # in one file are three different blocks, and dropping the number would
    # collapse them into one event and understate the exposure.
    where = file_name or entry_path or "an unnamed file"
    block = f" (block {seq})" if seq is not None else ""
    event.title = first_of(raw, "title", default=f"{value} found in leaked file {where}{block}")

    lines = [f"The monitored value '{value}' appears inside a leaked file."]
    if entry_path:
        lines.append(f"Path in the archive: {entry_path}")
    if seq is not None:
        lines.append(f"Block {seq} of that file (a block is a chunk of the file, "
                     f"not a single line).")
    if container_id:
        lines.append(f"LeakRadar container: {container_id}.")
    if signal_tags:
        lines.append(f"The file name indicates: {', '.join(signal_tags)}.")
    else:
        lines.append("The file name does not say what kind of data the file holds.")
    lines.append("Nothing was unlocked: no point was spent and no content was read.")
    event.description = first_of(raw, "description", default=" ".join(lines))

    # --- tags -------------------------------------------------------------
    event.add_tag("raw-file")
    event.add_tag("dataset:raw_files")
    event.add_tag("locked")
    for tag in signal_tags:
        event.add_tag(tag)
    if _STEALER_FOLDER.search(entry_path):
        event.add_tag("infostealer")
        event.add_tag("stealer-log")
    status = first_of(raw, "status").lower()
    if status in REMEDIATION_STATES:
        event.add_tag(f"remediation:{status}")

    event.meta = {
        "leakradar_id": first_of(raw, "id"),
        "dataset": "raw_files",
        "item_type": first_of(raw, "item_type", default="raw"),
        "container_id": container_id,
        "entry_path": entry_path,
        "file_name": file_name,
        "seq": seq,
        "unlocked": False,
        "has_password": False,          # never the password itself
        "monitored_value": value,
        "notification_id": first_of(raw, "notification_id"),
        "notification_run_id": first_of(raw, "notification_run_id", "run_id"),
        "remediation_status": status,
    }
    return event


# --- dispatch ---------------------------------------------------------------


@register("leakradar")
def normalize_leakradar(raw: dict[str, Any]) -> CanonicalEvent:
    """Pick the mapping by dataset. See the two shapes in the module docstring."""
    dataset = first_of(raw, "dataset", default="stealer_logs").lower()
    if dataset == "raw_files" or first_of(raw, "item_type").lower() == "raw":
        return normalize_raw_file_record(raw)
    return normalize_credential_record(raw)


def normalize_credential_record(raw: dict[str, Any]) -> CanonicalEvent:
    dataset = first_of(raw, "dataset", default="stealer_logs").lower()
    category = first_of(raw, "category", "leak_type", default="").lower()

    event = CanonicalEvent(
        source="leakradar",
        event_type=DATASET_TO_EVENT_TYPE.get(dataset, "credential_leak"),
    )

    # --- what we actually got -------------------------------------------
    url = first_of(raw, "url")
    username = first_of(raw, "username")
    masked = first_of(raw, "username_masked")
    is_email = bool(raw.get("is_email"))
    unlocked = bool(raw.get("unlocked"))
    # `has_password` is trusted when the producer states it, and derived from the
    # password field only when it does not.
    #
    # This was `bool(raw.get("password"))` alone, and that broke the case it
    # matters most in. A credential parsed out of an unlocked stealer block
    # deliberately carries NO password field -- the value is dropped in the
    # collector so it never reaches the queue -- and states `has_password: True`
    # instead. Deriving from the absent field turned that into False, which
    # switched off the escalation below, so a 2-character password on our own host
    # came out `high` instead of `critical`. The safety rule (never store the
    # password) was silently costing us the severity that rule exists to flag.
    if "has_password" in raw:
        has_password = bool(raw.get("has_password"))
    else:
        has_password = bool(raw.get("password"))
    strength = raw.get("password_strength")

    # Fail loudly instead of emitting a hollow event -- see LeakRadarShapeError.
    if not url and not username:
        raise LeakRadarShapeError(
            "leakradar record has neither 'url' nor 'username'; "
            f"keys present: {sorted(raw.keys())}"
        )

    # The asset the credential opens.
    if url:
        event.url = url
        event.add_observable("url", url, "site the credential opens")
        host = _host_of(url)
        if host:
            # The host is typed by looking at it, NOT assumed to be a domain.
            #
            # This said `add_observable("domain", host, ...)` unconditionally, and
            # a stealer log's url is very often a bare address --
            # 'http://198.51.100.7/' -- so the host was filed as a domain. The
            # risk engine matches IP observables only against the `ips` list, so a
            # monitored address arriving this way matched NOTHING: a confirmed
            # credential for our own host scored 36 (low) with the reason
            # "nothing of ours is named in this event".
            #
            # Same mistake as classify() in the collector's assets module, in a
            # second place. Both are now decided from the value.
            event.add_observable(
                _observable_type_of(host), host, "affected host",
            )

    # A masked username ('j***@corp.example.com') is useless as an indicator —
    # it matches nothing and cannot be pivoted on — so it is only used for the
    # title. The real value appears once the leak is unlocked.
    if username:
        event.add_observable(
            "email" if is_email else "username",
            username,
            "leaked account",
        )
    # Combolists carry the domain on its own field.
    email_domain = first_of(raw, "email_domain")
    if email_domain:
        event.add_observable("domain", email_domain, "domain of the leaked account")

    # --- severity ---------------------------------------------------------
    severity = first_of(raw, "severity", default=CATEGORY_SEVERITY.get(category, "high"))
    # An unlocked record with a weak password is an account that can be taken
    # over right now, not a warning about one.
    if unlocked and has_password and isinstance(strength, int) and strength <= 1:
        severity = "critical" if severity == "high" else severity
    event.severity = severity

    # --- confidence -------------------------------------------------------
    # Structured records from a paid feed; an unlocked one has been seen in
    # full, a locked one is still the provider's assertion.
    event.confidence = int(raw.get("confidence") or (85 if unlocked else 70))

    # --- when -------------------------------------------------------------
    event.observed_at = parse_timestamp(
        first_of(raw, "added_at", "published_at", "ingested_at", "sent_at", "date")
    )

    # --- title and description -------------------------------------------
    subject = username or masked or _host_of(url) or "unknown account"
    event.title = first_of(raw, "title", default=f"Credential leak: {subject}")

    lines = [f"Dataset: {dataset}."]
    if category:
        lines.append(f"Category: {category}.")
    if url:
        lines.append(f"Credential opens: {url}")
    if has_password:
        strength_text = f" (strength {strength})" if isinstance(strength, int) else ""
        lines.append(f"A password is present in the record{strength_text}.")
    else:
        lines.append("No password in the record." if unlocked else "Record is locked; the password has not been retrieved.")
    if not unlocked:
        lines.append("Locked: unlocking costs 1 point and reveals the full credential.")
    event.description = first_of(raw, "description", default=" ".join(lines))

    # --- tags -------------------------------------------------------------
    event.add_tag("credential-leak")
    event.add_tag(f"dataset:{dataset}")
    if category:
        event.add_tag(f"category:{category}")
    event.add_tag("unlocked" if unlocked else "locked")
    status = first_of(raw, "status").lower()
    if status in REMEDIATION_STATES:
        event.add_tag(f"remediation:{status}")

    # --- meta: everything worth keeping that is not an indicator ----------
    event.meta = {
        "leakradar_id": first_of(raw, "id"),
        "dataset": dataset,
        "category": category,
        "unlocked": unlocked,
        "has_password": has_password,          # never the password itself
        "password_strength": strength,
        # The length, with the value dropped. 'a 2-character password on our own
        # host' is the sentence an analyst needs, and it cannot be said without
        # this -- while the password itself still never leaves the collector.
        "password_length": raw.get("password_length"),
        "software": first_of(raw, "software", "soft", "browser"),
        "is_email": is_email,
        "remediation_status": status,
        "unlocked_at": first_of(raw, "unlocked_at"),
        "auto_unlocked": bool(raw.get("auto_unlocked")),
        "notification_run_id": first_of(raw, "notification_run_id", "run_id"),
        "monitored_value": first_of(raw, "notification_value", "monitored_value"),
    }

    # Free text only: the structured fields above are already mapped, and
    # re-scanning them would file the same indicator twice.
    extract_observables(event, first_of(raw, "description"), first_of(raw, "comment"))
    return event
