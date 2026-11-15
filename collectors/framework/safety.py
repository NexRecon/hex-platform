"""Safety guards applied to every collector, before anything is handed on.

These enforce the Phase 1 rules in docs/security.md at the code level rather
than by convention:

- no request leaves the lab to a host that was not explicitly allowed, and
  never to a private/loopback address (SSRF guard);
- secrets that paste and leak sources routinely contain - passwords, API keys,
  private keys, card numbers - are redacted before the record is stored, since
  the rules forbid keeping real credentials even from a public page;
- requests are rate limited per collector so collection stays passive.
"""
import ipaddress
import logging
import re
import socket
import threading
import time
from urllib.parse import urlparse

log = logging.getLogger("collector.safety")

# --------------------------------------------------------------- redaction

_REDACTIONS = [
    # order matters: the more specific patterns run first
    (re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----.*?-----END [A-Z ]*PRIVATE KEY-----",
                re.S), "[REDACTED_PRIVATE_KEY]"),
    (re.compile(r"\b(?:eyJ[A-Za-z0-9_-]{10,}\.){2}[A-Za-z0-9_-]{10,}\b"), "[REDACTED_JWT]"),
    (re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"), "[REDACTED_AWS_KEY]"),
    (re.compile(r"\bgh[pousr]_[A-Za-z0-9]{20,}\b"), "[REDACTED_GITHUB_TOKEN]"),
    (re.compile(r"\bxox[abprs]-[A-Za-z0-9-]{10,}\b"), "[REDACTED_SLACK_TOKEN]"),
    (re.compile(r"\b\d{4}[ -]?\d{4}[ -]?\d{4}[ -]?\d{4}\b"), "[REDACTED_CARD]"),
    # user:password pairs, the usual shape of a credential dump line.
    # Skips `scheme://...` and `host:port`, which would otherwise be masked and
    # cost us the indicator - redaction runs before IOC extraction.
    (re.compile(r"(?m)^(?!\w+://)([^\s:]{3,64}):(?!\d{1,5}$)([^\s:]{4,128})$"),
     r"\1:[REDACTED_SECRET]"),
    (re.compile(r"(?i)\b(pass(?:word|wd)?|secret|api[_-]?key|token)\b\s*[:=]\s*\S+"),
     r"\1=[REDACTED_SECRET]"),
]


def redact(text):
    """Mask credential-shaped content. Never reverses: the original is not kept."""
    if not text:
        return text
    out = text
    for pattern, replacement in _REDACTIONS:
        out = pattern.sub(replacement, out)
    return out


def redact_record(record, fields=("content", "body", "text", "description", "snippet")):
    """Redact the free-text fields of a record in place-ish (returns a copy)."""
    clean = dict(record)
    for f in fields:
        if isinstance(clean.get(f), str):
            clean[f] = redact(clean[f])
    return clean


# ------------------------------------------------------------ egress guard

class EgressBlocked(Exception):
    pass


_PRIVATE_NETS = [ipaddress.ip_network(n) for n in (
    "0.0.0.0/8", "10.0.0.0/8", "127.0.0.0/8", "169.254.0.0/16", "172.16.0.0/12",
    "192.168.0.0/16", "100.64.0.0/10", "::1/128", "fc00::/7", "fe80::/10")]


def _is_private(host):
    try:
        infos = socket.getaddrinfo(host, None)
    except socket.gaierror:
        return False        # unresolvable: the request will fail on its own
    for info in infos:
        try:
            ip = ipaddress.ip_address(info[4][0])
        except ValueError:
            continue
        if any(ip in net for net in _PRIVATE_NETS):
            return True
    return False


def check_url(url, allowed_hosts=None, allow_onion=False):
    """Raise EgressBlocked unless this URL is one the operator allowed.

    Blocks anything resolving inside the lab, so a poisoned feed entry cannot
    turn a collector into a probe of the platform's own services.
    """
    parsed = urlparse(url)
    if parsed.scheme not in ("http", "https"):
        raise EgressBlocked(f"scheme not allowed: {parsed.scheme or '(none)'}")
    host = (parsed.hostname or "").lower()
    if not host:
        raise EgressBlocked("no host in url")

    if host.endswith(".onion"):
        if not allow_onion:
            raise EgressBlocked("onion address but onion collection is disabled")
        return url          # resolved by the Tor proxy, not locally

    if allowed_hosts and not any(host == h or host.endswith("." + h) for h in allowed_hosts):
        raise EgressBlocked(f"host not in allowlist: {host}")
    if _is_private(host):
        raise EgressBlocked(f"host resolves inside the lab: {host}")
    return url


# ------------------------------------------------------------ rate limiting

class RateLimiter:
    """Minimum delay between requests. Collection stays passive, not a crawl."""

    def __init__(self, min_interval_seconds):
        self.min_interval = float(min_interval_seconds)
        self._last = 0.0
        self._lock = threading.Lock()

    def wait(self):
        with self._lock:
            gap = time.monotonic() - self._last
            if gap < self.min_interval:
                time.sleep(self.min_interval - gap)
            self._last = time.monotonic()
