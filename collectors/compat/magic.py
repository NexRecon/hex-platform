"""Drop-in stand-in for python-magic, backed by puremagic.

WHY THIS EXISTS
---------------
pycti does `import magic` at module load in opencti_api_client.py, and uses it
in exactly two places: `upload_file()` and `upload_pending_file()`, to guess the
MIME type of a file being uploaded. This connector never uploads files — it only
sends STIX bundles — so that code path is never reached.

The real python-magic is a thin ctypes wrapper around libmagic.so, a system
library that is not present in python:3.12-slim. Installing it needs apt, which
is not reliably reachable from this build environment. puremagic does the same
job in pure Python, with no system dependency, so this module exposes
python-magic's surface on top of it.

The Dockerfile installs this file over site-packages/magic.py ONLY when the real
python-magic fails to import. On an image that has libmagic, nothing changes.
"""

from __future__ import annotations

_DEFAULT_MIME = "application/octet-stream"
_DEFAULT_TEXT = "data"

try:
    import puremagic
except ImportError:  # puremagic missing too: degrade rather than break the import
    puremagic = None


def _fallback(mime: bool) -> str:
    return _DEFAULT_MIME if mime else _DEFAULT_TEXT


def from_file(filename, mime: bool = False) -> str:
    """MIME type (or description) of a file on disk."""
    if puremagic is None:
        return _fallback(mime)
    try:
        if mime:
            return puremagic.from_file(str(filename), mime=True) or _DEFAULT_MIME
        return puremagic.from_file(str(filename)) or _DEFAULT_TEXT
    except Exception:  # noqa: BLE001 - unknown type is not an error here
        return _fallback(mime)


def from_buffer(buffer, mime: bool = False) -> str:
    """MIME type (or description) of an in-memory buffer."""
    if puremagic is None:
        return _fallback(mime)
    try:
        if isinstance(buffer, str):
            buffer = buffer.encode("utf-8", errors="replace")
        if mime:
            return puremagic.from_string(buffer, mime=True) or _DEFAULT_MIME
        return puremagic.from_string(buffer) or _DEFAULT_TEXT
    except Exception:  # noqa: BLE001
        return _fallback(mime)


class Magic:
    """python-magic's class interface, for callers that use it."""

    def __init__(self, mime: bool = False, **_kwargs) -> None:
        self.mime = mime

    def from_file(self, filename) -> str:
        return from_file(filename, self.mime)

    def from_buffer(self, buffer) -> str:
        return from_buffer(buffer, self.mime)


def detect_from_filename(filename):
    return from_file(filename, mime=True)


def detect_from_content(buffer):
    return from_buffer(buffer, mime=True)


__all__ = [
    "Magic",
    "from_file",
    "from_buffer",
    "detect_from_filename",
    "detect_from_content",
]
