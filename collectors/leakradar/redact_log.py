"""What may be written to a log line about a leak record.

Separate from pipeline/app/redaction.py on purpose: that one scrubs payloads
on their way to storage and keeps everything it is not sure about, because an
archive that loses a field loses it for good. This one is the opposite -- it is
an allowlist. A log line only ever gets the fields named here, so a new field
appearing in a LeakRadar response cannot show up in a log by default.

Logs end up in Loki, in terminals, and in screenshots pasted into chats. A
password reaching one is not recoverable.
"""

from __future__ import annotations

from typing import Any

# The only keys that may ever appear in a log line.
LOGGABLE = (
    "id",
    "url",
    "dataset",
    "category",
    "unlocked",
    "is_email",
    "added_at",
    "status",
    "password_strength",
    "notification_run_id",
)


# Keys whose VALUE is never printed, whatever the dataset calls it.
#
# `safe_for_log` above is an allowlist and needs no such list. The tools are the
# other way round: they exist to show an unfamiliar response, so they print every
# field they find and must be told what to hold back. That list used to be copied
# into each tool, which meant a field hidden by one and printed by the next -- the
# same leak with extra steps. It lives here once, and a test asserts the tools use
# this and not a copy.
#
# `data`, `content`, `body`, `text` and `line` are here because a raw-file unlock
# is expected to return file content, and a line of a passwords file IS the
# credential.
NEVER_PRINT = frozenset({
    "password", "passwd", "pwd", "secret", "token", "api_key", "apikey",
    "line", "raw_line", "combo", "content", "snippet", "preview", "body",
    "text", "data", "cookie", "cookies", "hash", "private_key",
})


def is_secret_key(key: str) -> bool:
    """Should this field's value be withheld from a terminal or a chat?"""
    return str(key or "").strip().lower() in NEVER_PRINT


def _mask_user(value: Any) -> str:
    """'jdoe@corp.example.com' -> 'j***@corp.example.com'.

    The domain is the part worth seeing in a log (it says which asset is
    affected); the local part identifies a person and is not.
    """
    text = str(value or "")
    if not text:
        return ""
    if "@" in text:
        local, _, domain = text.partition("@")
        head = local[0] if local else "?"
        return f"{head}***@{domain}"
    return f"{text[0]}***" if text else ""


def safe_for_log(record: dict[str, Any]) -> dict[str, Any]:
    out: dict[str, Any] = {key: record[key] for key in LOGGABLE if key in record}
    if record.get("username"):
        out["username"] = _mask_user(record["username"])
    # Whether a password is present is signal; the password is not.
    out["has_password"] = bool(record.get("password"))
    return out
