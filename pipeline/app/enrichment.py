"""Enrichment — add context that the source did not provide.

Everything here is offline by design: no external API calls in the hot path,
so the pipeline stays fast and works on an air-gapped lab machine. Hooks for
online enrichment (VirusTotal, AbuseIPDB, MISP lookups) are marked below; add
them as separate enrichers with their own timeouts and caching.
"""

from __future__ import annotations

import ipaddress
import re
from typing import Any

from .cve_catalog import (FACT_KEYS, aggregate_facts, get_catalog, scoped_facts,
                          summarize_provenance)
from .logger import get_logger
from .schema import CanonicalEvent

logger = get_logger(__name__)

# Keyword -> tag. Cheap, deterministic, and good enough to steer triage.
KEYWORD_TAGS: dict[str, tuple[str, ...]] = {
    "ransom": ("ransomware",),
    "locker": ("ransomware",),
    "encrypted your": ("ransomware",),
    "combolist": ("credential-leak", "combolist"),
    "combo list": ("credential-leak", "combolist"),
    "stealer": ("infostealer", "credential-leak"),
    "redline": ("infostealer", "malware:redline"),
    "raccoon": ("infostealer", "malware:raccoon"),
    "lumma": ("infostealer", "malware:lumma"),
    "vidar": ("infostealer", "malware:vidar"),
    "cookies": ("session-hijacking",),
    "rdp": ("initial-access", "rdp"),
    "vpn access": ("initial-access", "vpn"),
    "shell access": ("initial-access", "webshell"),
    "webshell": ("initial-access", "webshell"),
    "database dump": ("data-leak", "database"),
    "sql dump": ("data-leak", "database"),
    "passport": ("pii",),
    "credit card": ("carding", "pii"),
    "cvv": ("carding",),
    "fullz": ("carding", "pii"),
    "0day": ("exploit", "zero-day"),
    "zero-day": ("exploit", "zero-day"),
    "exploit": ("exploit",),
    "botnet": ("botnet",),
    "phishing": ("phishing",),
    "ddos": ("ddos",),
}

SUSPICIOUS_TLDS = {"tk", "ml", "ga", "cf", "gq", "top", "xyz", "zip", "mov", "click", "work", "su", "ru"}
FREE_MAIL = {"gmail.com", "yahoo.com", "hotmail.com", "outlook.com", "mail.ru", "proton.me", "protonmail.com"}

_WORD_RE = re.compile(r"[a-z0-9]+")


def _text_of(event: CanonicalEvent) -> str:
    return " ".join([event.title or "", event.description or "", " ".join(event.tags)]).lower()


# --- individual enrichers ----------------------------------------------------


def enrich_keywords(event: CanonicalEvent) -> None:
    text = _text_of(event)
    for keyword, tags in KEYWORD_TAGS.items():
        if keyword in text:
            for tag in tags:
                event.add_tag(tag)


def enrich_observable_context(event: CanonicalEvent) -> None:
    """Annotate each observable with what we can infer locally."""
    reputation: dict[str, Any] = event.meta.setdefault("reputation", {})

    for observable in event.observables:
        value = observable.value

        if observable.type == "ipv4":
            try:
                ip = ipaddress.ip_address(value)
                notes = []
                if ip.is_global:
                    notes.append("public")
                if ip.is_multicast:
                    notes.append("multicast")
                observable.description = (observable.description or "") + (" [" + ",".join(notes) + "]" if notes else "")
            except ValueError:
                pass

        elif observable.type == "domain":
            tld = value.rsplit(".", 1)[-1]
            if tld in SUSPICIOUS_TLDS:
                event.add_tag("suspicious-tld")
                reputation[value] = "suspicious-tld"
            # A long random-looking label is a DGA smell.
            label = value.split(".", 1)[0]
            if len(label) >= 12 and _entropy_like(label):
                event.add_tag("possible-dga")
                reputation[value] = "possible-dga"

        elif observable.type == "onion":
            event.add_tag("darkweb")

        elif observable.type == "email":
            domain = value.split("@", 1)[-1]
            if domain in FREE_MAIL:
                observable.description = (observable.description or "") + " [free mail provider]"
            else:
                event.add_tag("corporate-email")

        elif observable.type == "cve":
            event.add_tag("vulnerability")
            year = value.split("-")[1] if "-" in value else ""
            if year:
                event.add_tag(f"cve-year:{year}")

        elif observable.type in ("md5", "sha1", "sha256"):
            event.add_tag("file-hash")

        elif observable.type == "btc_address":
            event.add_tag("cryptocurrency")


def _enrich_cve_facts(event: CanonicalEvent) -> None:
    """Keep each claim attached to its CVE; event fields are policy aggregates."""
    cves = sorted({o.value.strip().upper() for o in event.observables if o.type == "cve"})
    if not cves:
        return
    source_mapping = scoped_facts(event.meta, cves)
    mapping = {}
    for cve in cves:
        source = source_mapping[cve]
        try:
            facts = dict(get_catalog().facts_for(cve))
        except Exception as exc:
            logger.warning("CVE catalog lookup failed",
                           extra={"cve": cve, "error": type(exc).__name__})
            facts = {}
        # A source score never borrows a version or provenance from another score.
        if "cvss_score" in source:
            facts.pop("cvss_version", None)
        facts.update(source)
        for metric, key in (("cvss", "cvss_score"), ("kev", "kev_listed")):
            if key in source:
                facts[f"{metric}_facts_source"] = source.get(
                    f"{metric}_facts_source", source.get("cve_facts_source") or event.source)
                facts[f"{metric}_facts_fetched_at"] = source.get(
                    f"{metric}_facts_fetched_at", source.get("cve_facts_fetched_at") or "unknown")
        summarize_provenance(facts)
        if source.get("cve_facts_stale") is True:
            facts["cve_facts_stale"] = True
        if facts.get("kev_listed") is True:
            event.add_tag("known-exploited")
            event.add_tag("cisa-kev")
            if facts.get("kev_ransomware_campaign") in (True, "Known", "known"):
                event.add_tag("kev-ransomware-campaign")
        else:
            # Do not retain a catalog's positive-only details after a source override.
            for key in ("kev_date_added", "kev_due_date", "kev_ransomware_campaign"):
                facts.pop(key, None)
        if facts.get("cve_facts_stale"):
            event.add_tag("cve-facts-stale")
        mapping[cve] = facts
    event.meta["cve_facts"] = mapping
    for key in FACT_KEYS:
        event.meta.pop(key, None)
    event.meta.update(aggregate_facts(mapping))


def _entropy_like(label: str) -> bool:
    """Crude randomness test: few vowels in a long label."""
    vowels = sum(1 for ch in label if ch in "aeiou")
    return vowels / max(len(label), 1) < 0.25


def enrich_counts(event: CanonicalEvent) -> None:
    counts: dict[str, int] = {}
    for observable in event.observables:
        counts[observable.type] = counts.get(observable.type, 0) + 1
    event.meta["observable_counts"] = counts
    event.meta["observable_total"] = len(event.observables)


def enrich_confidence(event: CanonicalEvent) -> None:
    """More corroborating detail = more confidence, capped."""
    bonus = 0
    if len(event.observables) >= 3:
        bonus += 5
    if event.url:
        bonus += 5
    if event.validation_errors:
        bonus -= 10
    if event.source == "unknown" or "unmapped-source" in event.tags:
        bonus -= 15
    event.confidence = max(0, min(100, event.confidence + bonus))


# --- placeholder for online enrichment --------------------------------------


def enrich_external(event: CanonicalEvent) -> None:
    """Hook for API-backed enrichment (AbuseIPDB / VirusTotal / MISP).

    Left disabled on purpose: online lookups need API keys, rate limiting and a
    cache, and they must never block the consumer loop. Implement as an async
    side-channel or a separate enrichment worker, then call it here.
    """
    return None


ENRICHERS = (
    enrich_keywords,
    enrich_observable_context,
    _enrich_cve_facts,
    enrich_counts,
    enrich_confidence,
)


def enrich(event: CanonicalEvent) -> CanonicalEvent:
    for enricher in ENRICHERS:
        try:
            enricher(event)
        except Exception as exc:  # noqa: BLE001 - one bad enricher must not drop the event
            logger.warning(
                "enricher failed",
                extra={"enricher": enricher.__name__, "error": str(exc), "event_id": event.id},
            )
    return event
