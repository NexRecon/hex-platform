"""Transform stage: parse -> normalize -> validate -> IOC-type -> enrich.

Mirrors the logical NiFi pipeline so the same rules can later move into NiFi
(e.g. via ExecuteStreamCommand). Pure-python, no external deps.
"""
import hashlib
import ipaddress
import re
from datetime import datetime, timezone

SEVERITY_BASE = {"low": 25, "medium": 50, "high": 75, "critical": 90}

# RFC 5737 documentation ranges (the only IPs allowed in the lab)
_LAB_NETS = [ipaddress.ip_network(n) for n in
             ("192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24")]
_LAB_SUFFIXES = (".example", ".test", ".example.com")
_SHA256_RE = re.compile(r"^[a-f0-9]{64}$")
_MD5_RE = re.compile(r"^[a-f0-9]{32}$")


def normalize(ioc_type, value):
    """Canonicalize a value for consistent storage & dedup."""
    v = value.strip()
    if ioc_type in ("domain", "email", "sha256", "md5"):
        v = v.lower()
    if ioc_type == "url":
        v = v.strip().rstrip("/")
        # lowercase scheme + host only
        m = re.match(r"^(\w+://)([^/]+)(.*)$", v)
        if m:
            v = m.group(1).lower() + m.group(2).lower() + m.group(3)
    return v


def is_lab_safe(ioc_type, value):
    """True only for RFC-reserved lab ranges (defense-in-depth: never real IOCs)."""
    try:
        if ioc_type == "ipv4":
            ip = ipaddress.ip_address(value)
            return any(ip in n for n in _LAB_NETS)
        if ioc_type in ("domain", "url", "email"):
            host = value
            if ioc_type == "url":
                m = re.match(r"^\w+://([^/]+)", value)
                host = m.group(1) if m else value
            if ioc_type == "email":
                host = value.split("@")[-1]
            return host.lower().endswith(_LAB_SUFFIXES)
        if ioc_type == "sha256":
            return bool(_SHA256_RE.match(value.lower()))
        if ioc_type == "md5":
            return bool(_MD5_RE.match(value.lower()))
    except ValueError:
        return False
    return False


def dedup_hash(ioc_type, normalized_value):
    return hashlib.sha256(f"{ioc_type}|{normalized_value}".encode()).hexdigest()


def enrich(record, normalized_value):
    sev = record.get("severity", "low")
    conf = int(record.get("confidence", 50))
    score = min(100, int(SEVERITY_BASE.get(sev, 25) * (0.5 + conf / 200.0) + conf / 5))
    tags = sorted(set(list(record.get("tags", [])) + ["lab", "synthetic", record["ioc_type"]]))
    return score, tags


def process(record):
    """Return (doc, dedup_hash, valid) for a raw record."""
    ioc_type = record["ioc_type"]
    norm = normalize(ioc_type, record["value"])
    valid = is_lab_safe(ioc_type, norm)
    dh = dedup_hash(ioc_type, norm)
    score, tags = enrich(record, norm)
    now = datetime.now(timezone.utc).isoformat()
    doc = {
        "lab_id": record["lab_id"],
        "ioc_type": ioc_type,
        "value": record["value"],
        "value_normalized": norm,
        "dedup_hash": dh,
        "malware": record.get("malware"),
        "threat_actor": record.get("threat_actor"),
        "campaign": record.get("campaign"),
        "cve": record.get("cve"),
        "mitre_technique": record.get("mitre_technique"),
        "first_seen": record.get("first_seen"),
        "last_seen": record.get("first_seen"),
        "ingested_at": now,
        "source": record.get("source"),
        "confidence": int(record.get("confidence", 50)),
        "severity": record.get("severity", "low"),
        "severity_score": score,
        "tags": tags,
        "lab": True,
    }
    return doc, dh, valid
