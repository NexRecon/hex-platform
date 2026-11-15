"""Ingestion event envelope: schema, deterministic ids, validation.

The envelope wraps whatever a collector produced WITHOUT reshaping it, so the
original record stays recoverable (`raw_data` is stored verbatim). Normalization
happens later, in NiFi.

`event_id` is derived from a per-type dedup key rather than being random, so the
same collected item always gets the same id. That id becomes the Elasticsearch
document id, which makes re-ingesting a batch idempotent instead of duplicating.
"""
import hashlib
import json
import re
import uuid
from datetime import datetime, timezone

SCHEMA_VERSION = "1.0"

# Namespace for UUIDv5. Fixed forever: changing it re-ids every existing event.
NS_INGEST = uuid.UUID("6f2c4e9a-1d3b-5a7c-9e11-0b8d4f6a2c31")

# Data types the platform actually has collectors for (present or scaffolded).
# Do not extend without a collector that emits it.
DATA_TYPES = {"IOC", "WEB_CONTENT", "ONION_CONTENT", "RSS_ITEM",
              "PASTE_ITEM", "TELEGRAM_MESSAGE"}

# IOC sub-types as they appear in the existing synthetic dataset.
IOC_TYPES = {"domain", "ipv4", "url", "email", "sha256", "md5"}

_URL_SPLIT = re.compile(r"^(\w+://)([^/]+)(.*)$")


def utcnow():
    return datetime.now(timezone.utc).isoformat()


def canonical_ioc(ioc_type, value):
    """Canonical form used for the dedup key.

    Mirrors pipeline/process.py:normalize so an IOC ingested through the
    gateway lands on the same key as one processed by the batch seeder.
    """
    v = (value or "").strip()
    if ioc_type in ("domain", "email", "sha256", "md5"):
        return v.lower()
    if ioc_type == "url":
        v = v.rstrip("/")
        m = _URL_SPLIT.match(v)
        if m:
            v = m.group(1).lower() + m.group(2).lower() + m.group(3)
        return v
    return v


def _stable_json(obj):
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def dedup_key(data_type, raw, source):
    """Deterministic identity for an item. Never hashes the whole document.

    Falls back to a content hash only when the item carries no usable identifier,
    which is the one case where a changed field legitimately means a new item.
    """
    if data_type == "IOC":
        t = raw.get("ioc_type", "")
        return f"IOC|{t}|{canonical_ioc(t, raw.get('value'))}"

    if data_type in ("WEB_CONTENT", "ONION_CONTENT"):
        url = (raw.get("url") or raw.get("canonical_url") or "").rstrip("/").lower()
        body = raw.get("content") or raw.get("body") or ""
        digest = hashlib.sha256(body.encode("utf-8", "replace")).hexdigest()
        return f"{data_type}|{url}|{digest}"

    if data_type in ("RSS_ITEM", "PASTE_ITEM", "TELEGRAM_MESSAGE"):
        ident = raw.get("guid") or raw.get("link") or raw.get("id")
        if ident:
            return f"{data_type}|{source}|{ident}"
        # RSS 2.0 makes guid and link optional; without the content-hash
        # fallback below, every such item in a feed shared one key and each
        # new one overwrote the last

    ident = raw.get("id") or raw.get("lab_id") or raw.get("external_id")
    if ident:
        return f"{data_type}|{source}|{ident}"
    return f"{data_type}|{source}|sha256:{hashlib.sha256(_stable_json(raw).encode()).hexdigest()}"


def event_id(key):
    return str(uuid.uuid5(NS_INGEST, key))


def build(raw, *, collector, source, data_type, batch_id, raw_object,
          collection_timestamp=None, source_ref=None, collector_version="1.0",
          metadata=None):
    """Wrap one collected record in the ingestion envelope."""
    key = dedup_key(data_type, raw, source)
    return {
        "schema_version": SCHEMA_VERSION,
        "event_id": event_id(key),
        "dedup_key": key,
        "source": source,
        "collector": collector,
        "collection_timestamp": collection_timestamp or utcnow(),
        "ingestion_timestamp": utcnow(),
        "data_type": data_type,
        "raw_data": raw,
        "metadata": metadata or {},
        "provenance": {
            "collector": collector,
            "collector_version": collector_version,
            "source": source,
            "source_ref": source_ref,
            "batch_id": batch_id,
            # where the untouched batch lives, so the original is always reachable
            "raw_object": raw_object,
            "transformations": [],
        },
    }


class ValidationError(ValueError):
    pass


def validate(env):
    """Structural check only. Content rules belong in NiFi, not here."""
    for f in ("event_id", "source", "collector", "collection_timestamp",
              "ingestion_timestamp", "data_type", "raw_data", "provenance"):
        if not env.get(f):
            raise ValidationError(f"missing field: {f}")
    if env["data_type"] not in DATA_TYPES:
        raise ValidationError(f"unknown data_type: {env['data_type']}")
    if not isinstance(env["raw_data"], dict):
        raise ValidationError("raw_data must be an object")
    if env["data_type"] == "IOC":
        t = env["raw_data"].get("ioc_type")
        if t not in IOC_TYPES:
            raise ValidationError(f"unknown ioc_type: {t}")
        if not env["raw_data"].get("value"):
            raise ValidationError("IOC without a value")
    return True
