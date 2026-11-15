"""Strip secrets out of a payload before it is stored or dead-lettered.

WHY THIS EXISTS
---------------
The pipeline archives the untouched collector payload to MinIO so a rule change
can be replayed against the original data. That is the right call for every
source except the ones that carry credentials — and those are exactly the
sources this platform exists for.

A normalizer can refuse to put a password in the event (leakradar.py records
only `has_password`), but the raw archive would still hold it in plain text.
The protection has to be applied where the data is written, not where the event
is built.

Two layers, deliberately:

  1. At the source — LeakRadar can redact passwords server-side
     (PATCH /profile/preferences). Best: the secret never reaches us.
  2. Here — in case that setting is off, changes, or another source is added
     by someone who did not read this file.

What is NOT redacted: file hashes. `hash`, `md5`, `sha256` are observables, not
secrets, and losing them would empty the events.
"""

from __future__ import annotations

import json
import re
from typing import Any

REDACTED = "[redacted]"

# Key names whose VALUE is a secret, whatever the source.
SECRET_KEYS = {
    "password", "passwd", "pwd", "pass", "plaintext_password", "password_hash",
    "secret", "client_secret", "api_key", "apikey", "api_token", "access_token",
    "refresh_token", "token", "authorization", "auth", "credentials",
    "cookie", "cookies", "session", "session_id", "sessionid",
    "private_key", "privatekey", "ssh_key", "pem",
    "credit_card", "card_number", "cardnumber", "cvv", "cvc", "pin", "otp",
    "iban", "account_number", "ssn", "national_id",
}

# Any key CONTAINING one of these is treated as a secret too, to catch
# spellings we have not seen ("user_password", "smtp-passwd", "PasswordPlain").
SECRET_SUBSTRINGS = ("password", "passwd", "secret", "api_key", "apikey", "private_key")

# Keys that merely DESCRIBE a secret without being one. They are signal we
# want: password_strength is LeakRadar's 0-4 rating, and a weak score on an
# exposed corporate account is exactly what raises the event's severity.
# Without this list the substring rule above would swallow them.
NOT_SECRET_KEYS = {
    "password_strength", "passwordstrength", "password_score",
    "has_password", "password_present", "password_count", "passwords_count",
    "password_range", "password_policy", "password_last_set", "password_age",
}

# Extra keys per source, for fields only that source uses.
SOURCE_SECRET_KEYS: dict[str, set[str]] = {
    # LeakRadar returns the credential itself, and raw lines that contain it.
    #
    # `text` is the one that matters most and was missing. An unlocked raw part
    # (GET /search/raw/part) returns the file's contents in a field called
    # `text` -- measured at 31,297 characters of a stealer log's
    # 'All Passwords.txt', i.e. 217 stanzas of SOFT/URL/USER/PASS in plain text.
    # Nothing above catches a field named `text`: it has no secret-looking name
    # and the passwords are inside its VALUE, not in a key. So the whole block
    # would have gone into the MinIO archive verbatim.
    #
    # The real defence is that the approval watcher parses the block in memory
    # and publishes only structured records, so `text` never reaches the queue.
    # This entry is the second line: if a raw part ever arrives here anyway --
    # a new code path, a replayed message, a dead letter -- it is redacted
    # rather than archived.
    "leakradar": {"line", "raw_line", "combo", "combolist_line", "stealer_line",
                  "text", "content", "body", "part", "block"},
    # Paste bodies are free text; they are truncated and kept, but a field
    # literally named after a credential is still redacted by the rules above.
}

_INLINE_SECRET_RE = re.compile(
    r'("(?:[\w-]*(?:password|passwd|secret|token|api[_-]?key)[\w-]*)"\s*:\s*)"(?:[^"\\]|\\.)*"',
    re.IGNORECASE,
)


def is_secret_key(key: str, source: str = "") -> bool:
    lowered = (key or "").strip().lower()
    if lowered in NOT_SECRET_KEYS:
        return False  # checked first: these contain 'password' but are metadata
    if lowered in SECRET_KEYS:
        return True
    if any(part in lowered for part in SECRET_SUBSTRINGS):
        return True
    return lowered in SOURCE_SECRET_KEYS.get((source or "").lower(), set())


def redact(payload: Any, source: str = "") -> tuple[Any, int]:
    """Deep-copy a payload with every secret value replaced.

    Returns (clean_payload, number_of_values_redacted). The count is logged so
    it is visible that redaction ran, without logging what was removed.
    """
    count = 0

    def walk(node: Any) -> Any:
        nonlocal count
        if isinstance(node, dict):
            clean = {}
            for key, value in node.items():
                if is_secret_key(str(key), source) and value not in (None, "", [], {}):
                    clean[key] = REDACTED
                    count += 1
                else:
                    clean[key] = walk(value)
            return clean
        if isinstance(node, list):
            return [walk(item) for item in node]
        return node

    return walk(payload), count


def redact_text(text: str, source: str = "") -> str:
    """Redact a payload we only have as text — a dead-lettered message body.

    Tries JSON first; falls back to a regex over `"password": "..."` pairs so a
    malformed message still does not park a secret in the dead-letter queue.
    """
    if not text:
        return text
    try:
        parsed = json.loads(text)
    except (json.JSONDecodeError, TypeError):
        return _INLINE_SECRET_RE.sub(lambda m: f'{m.group(1)}"{REDACTED}"', text)
    clean, _ = redact(parsed, source)
    return json.dumps(clean, ensure_ascii=False, default=str)
