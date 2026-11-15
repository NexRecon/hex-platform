"""Data-quality checks.

Two jobs:
  1. Validate the shape of an incoming raw message before we waste work on it.
  2. Validate each observable (IP / domain / email / hash / URL / CVE ...) and
     drop the ones that are clearly junk, so OpenCTI never receives garbage.
"""

from __future__ import annotations

import ipaddress
import re
from typing import Any

from .schema import EVENT_TYPES, OBSERVABLE_TYPES, SEVERITIES, CanonicalEvent

DOMAIN_RE = re.compile(
    r"^(?=.{1,253}$)(?!-)[a-z0-9-]{1,63}(?<!-)(\.(?!-)[a-z0-9-]{1,63}(?<!-))+$",
    re.IGNORECASE,
)
ONION_RE = re.compile(r"^[a-z2-7]{16}\.onion$|^[a-z2-7]{56}\.onion$", re.IGNORECASE)
EMAIL_RE = re.compile(r"^[^@\s]{1,64}@(?=.{1,253}$)[a-z0-9.-]+\.[a-z]{2,}$", re.IGNORECASE)
URL_RE = re.compile(r"^(https?|ftp)://[^\s/$.?#].[^\s]*$", re.IGNORECASE)
MD5_RE = re.compile(r"^[a-f0-9]{32}$", re.IGNORECASE)
SHA1_RE = re.compile(r"^[a-f0-9]{40}$", re.IGNORECASE)
SHA256_RE = re.compile(r"^[a-f0-9]{64}$", re.IGNORECASE)
CVE_RE = re.compile(r"^CVE-\d{4}-\d{4,7}$", re.IGNORECASE)
BTC_RE = re.compile(r"^(bc1[a-z0-9]{25,62}|[13][a-km-zA-HJ-NP-Z1-9]{25,34})$")
USERNAME_RE = re.compile(r"^[\w.@+-]{2,64}$", re.UNICODE)

# Values that are technically well-formed but never worth sending onward.
NOISE_DOMAINS = {"example.com", "localhost", "test.com", "domain.com", "email.com"}

# A file name looks exactly like a domain to a regex: 'report.pdf' matches the
# same shape as 'evil.com'. Pastes and dumps are full of file names, so without
# this list every one of them would reach OpenCTI as a domain observable.
# Only extensions that are NOT real TLDs are listed — .zip and .mov are both,
# so they stay out of it and are handled as suspicious TLDs instead.
NON_DOMAIN_SUFFIXES = {
    "txt", "pdf", "doc", "docx", "xls", "xlsx", "ppt", "pptx", "rtf", "odt",
    "exe", "dll", "msi", "bat", "cmd", "ps1", "vbs", "scr", "jar", "apk",
    "png", "jpg", "jpeg", "gif", "bmp", "svg", "ico", "webp", "mp3", "mp4", "avi",
    "json", "xml", "yml", "yaml", "ini", "conf", "cfg", "toml", "env",
    "js", "css", "php", "py", "rb", "java", "cpp", "cs", "go", "rs", "sql",
    "log", "csv", "tsv", "md", "bak", "tmp", "dat", "bin", "iso", "img",
    "rar", "tar", "gz", "bz2", "xz", "db", "sqlite", "pem", "key", "crt", "pcap",
}

# --- LAB MODE ---------------------------------------------------------------
# The lab's defense-in-depth rule (same as the existing pipeline/process.py):
# only RFC 5737 documentation ranges and reserved test suffixes may enter the
# platform, so a real-world IOC can never be ingested by accident.
#
# LAB_MODE=true   -> ONLY lab-safe values are accepted; everything real is
#                    dropped and recorded in validation_errors.
# LAB_MODE=false  -> production behaviour: real indicators accepted, RFC 5737
#                    and the noise list rejected.
#
# Note: .onion addresses are never "lab-safe", so dark-web collectors
# (Ahmia / TorBot) need LAB_MODE=false.
LAB_NETS = [
    ipaddress.ip_network(net)
    for net in ("192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24")
]
LAB_SUFFIXES = (".example", ".test", ".example.com")

_LAB_MODE = False


def set_lab_mode(enabled: bool) -> None:
    """Called once at startup from main.py."""
    global _LAB_MODE
    _LAB_MODE = bool(enabled)


def lab_mode() -> bool:
    return _LAB_MODE


def host_of(type_: str, value: str) -> str:
    """The hostname an observable refers to, whatever form it takes."""
    value = (value or "").strip()
    if type_ == "url":
        return value.split("//")[-1].split("/")[0].split(":")[0].lower()
    if type_ == "email":
        return value.split("@", 1)[-1].lower()
    return value.lower().rstrip(".")


def is_lab_safe(type_: str, value: str) -> bool:
    """Mirrors process.is_lab_safe: RFC 5737 IPs and reserved test suffixes."""
    if type_ in ("ipv4", "ipv6"):
        try:
            ip = ipaddress.ip_address(value.strip())
        except ValueError:
            return False
        return any(ip in net for net in LAB_NETS)
    if type_ in ("domain", "url", "email", "onion"):
        return host_of(type_, value).endswith(LAB_SUFFIXES)
    # Hashes, CVEs, usernames and wallet addresses carry no network reachability.
    return True


def keep_ip(value: str) -> bool:
    """Should an IP found in free text become an observable?"""
    if not is_ipv4(value) and not is_ipv6(value):
        return False
    if _LAB_MODE:
        return is_lab_safe("ipv4", value)
    return not is_private_ip(value)


def is_ipv4(value: str) -> bool:
    try:
        return isinstance(ipaddress.ip_address(value), ipaddress.IPv4Address)
    except ValueError:
        return False


def is_ipv6(value: str) -> bool:
    try:
        return isinstance(ipaddress.ip_address(value), ipaddress.IPv6Address)
    except ValueError:
        return False


def is_private_ip(value: str) -> bool:
    try:
        ip = ipaddress.ip_address(value)
    except ValueError:
        return False
    return ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_reserved


def is_domain(value: str) -> bool:
    value = value.strip().rstrip(".")
    if not DOMAIN_RE.match(value):
        return False
    if value.rsplit(".", 1)[-1].lower() in NON_DOMAIN_SUFFIXES:
        return False  # a file name, not a host
    if _LAB_MODE:
        # example.com IS the lab's own domain here, so the noise list is off.
        return True
    return value.lower() not in NOISE_DOMAINS


def is_onion(value: str) -> bool:
    return bool(ONION_RE.match(value.strip()))


def is_email(value: str) -> bool:
    value = value.strip()
    if not EMAIL_RE.match(value):
        return False
    if _LAB_MODE:
        return True
    return value.split("@", 1)[1].lower() not in NOISE_DOMAINS


def is_url(value: str) -> bool:
    return bool(URL_RE.match(value.strip()))


_CHECKS = {
    "ipv4": is_ipv4,
    "ipv6": is_ipv6,
    "domain": is_domain,
    "onion": is_onion,
    "email": is_email,
    "url": is_url,
    "md5": lambda v: bool(MD5_RE.match(v.strip())),
    "sha1": lambda v: bool(SHA1_RE.match(v.strip())),
    "sha256": lambda v: bool(SHA256_RE.match(v.strip())),
    "cve": lambda v: bool(CVE_RE.match(v.strip())),
    "btc_address": lambda v: bool(BTC_RE.match(v.strip())),
    "username": lambda v: bool(USERNAME_RE.match(v.strip())),
    "file_name": lambda v: 0 < len(v.strip()) <= 255,
}


def is_format_valid(type_: str, value: str) -> bool:
    """Shape only — ignores lab mode. Used to explain why something was dropped."""
    check = _CHECKS.get((type_ or "").lower())
    if check is None:
        return bool(value and value.strip())
    return check(value)


def validate_observable(type_: str, value: str) -> bool:
    type_ = (type_ or "").lower()
    ok = is_format_valid(type_, value)
    if ok and _LAB_MODE and not is_lab_safe(type_, value):
        return False  # real-world indicator in a lab-only platform
    return ok


class RawMessageError(ValueError):
    """The raw message from RabbitMQ is not usable at all."""


def validate_raw(raw: Any) -> dict[str, Any]:
    """Shape-check a decoded RabbitMQ payload. Raises RawMessageError."""
    if not isinstance(raw, dict):
        raise RawMessageError(f"payload must be a JSON object, got {type(raw).__name__}")
    if not raw:
        raise RawMessageError("payload is empty")
    source = raw.get("source") or (raw.get("meta") or {}).get("source")
    if not source:
        raise RawMessageError("payload has no 'source' field")
    return raw


def validate_event(event: CanonicalEvent, drop_invalid: bool = True) -> CanonicalEvent:
    """Validate a normalized event in place and record what was wrong."""
    errors: list[str] = []

    if event.event_type not in EVENT_TYPES:
        errors.append(f"unknown event_type '{event.event_type}' -> other")
        event.event_type = "other"

    if event.severity not in SEVERITIES:
        errors.append(f"unknown severity '{event.severity}' -> medium")
        event.severity = "medium"

    try:
        event.confidence = max(0, min(100, int(event.confidence)))
    except (TypeError, ValueError):
        errors.append("confidence not an integer -> 50")
        event.confidence = 50

    kept: list = []
    for observable in event.observables:
        if observable.type not in OBSERVABLE_TYPES:
            errors.append(f"unknown observable type '{observable.type}'")
            observable.valid = False
        elif not validate_observable(observable.type, observable.value):
            reason = (
                "not lab-safe"
                if _LAB_MODE and is_format_valid(observable.type, observable.value)
                else "invalid"
            )
            errors.append(f"{reason} {observable.type}: {observable.value[:80]}")
            observable.valid = False
        else:
            observable.value = observable.value.strip()
            if observable.type in ("domain", "email", "onion"):
                observable.value = observable.value.lower().rstrip(".")
            elif observable.type in ("md5", "sha1", "sha256"):
                observable.value = observable.value.lower()
            elif observable.type == "cve":
                observable.value = observable.value.upper()
            observable.valid = True
        if observable.valid or not drop_invalid:
            kept.append(observable)

    event.observables = kept
    event.validation_errors = errors
    if not event.title:
        event.title = f"{event.event_type} from {event.source}"
    return event


def is_publishable(event: CanonicalEvent) -> bool:
    """An event with nothing technical in it is not worth sending to OpenCTI."""
    return bool(event.observables) or event.event_type in (
        "ransomware_post",
        "forum_post",
        "market_listing",
        "onion_service",
    )
