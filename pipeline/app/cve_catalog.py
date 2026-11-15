"""A small local catalog of CVE facts: CVSS score, and whether CISA lists it
as actively exploited.

WHY THIS FILE EXISTS
--------------------
The assessment policy has had a `kev_listed` rule since it was written, and
`facts_of()` has always read `meta["kev_listed"]`. Neither could ever fire,
because nothing in the platform set it. Same for CVSS: `facts_of()` reads
`meta["cvss_score"]`, nothing wrote it, so EVERY vulnerability_reference event
took the `vulnerability-without-cvss` rule and read `severity: unknown`.

So the platform has been treating a CVE that CISA says is being exploited in
the wild exactly like a CVE nobody has ever seen used. That is the single most
important signal in vulnerability triage, and it was absent -- not wrong,
absent.

WHY A LOCAL FILE AND NOT A LOOKUP
---------------------------------
Three live options were available, and each one was rejected for a reason that
has already cost this project time:

1. Query OpenCTI's GraphQL for the vulnerability's score. Rejected: the
   platform's GraphQL shape is version-coupled, which is precisely the trap
   that pinned the connectors to 6.2.18 and forced a patched image. An
   enrichment that breaks on upgrade is worse than no enrichment, because it
   fails in the hot path.
2. Call NVD or CISA from inside the pipeline. Rejected: the pipeline sits on
   internal networks with no egress by design, and enrichment.py's first line
   promises "no external API calls in the hot path". A network call per event
   also means a slow source can stall processing.
3. Derive it from the connector's labels. Rejected: the CISA KEV connector
   applies no label and no attribute saying "known exploited" -- that is the
   original finding. There is nothing to read.

So: a plain JSON file, refreshed out of band by tools/refresh_cve_catalog.py,
read from the already-mounted read-only config folder. Offline, fast,
deterministic, and it cannot break on a platform upgrade.

WHAT IT WILL NOT DO
-------------------
It never guesses. A CVE absent from the catalog returns None, and None means
"not known", which the policy already handles as `unknown` -- an independent
value, not a low score. The project rule is that we do not fabricate threat
intelligence, and a plausible-looking CVSS is fabricated intelligence.

Staleness is reported, never silently tolerated: KEV grows, so a catalog from
two months ago will say "not exploited" about something that is. `age_days`
and `is_stale` exist so a caller can mark the fact rather than trust it blind.
"""

from __future__ import annotations

import json
import os
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from .logger import get_logger

logger = get_logger(__name__)

DEFAULT_PATH = os.environ.get("CVE_CATALOG_FILE", "/app/config/cve_catalog.json")
# KEV gains entries continuously. Past this, the catalog still answers but a
# negative answer stops being trustworthy.
STALE_AFTER_DAYS = int(os.environ.get("CVE_CATALOG_STALE_DAYS", "14") or 14)


FACT_KEYS = (
    "cvss_score", "cvss_version", "kev_listed", "kev_date_added", "kev_due_date",
    "kev_ransomware_campaign", "cve_facts_source", "cve_facts_fetched_at",
    "cve_facts_stale", "cvss_facts_source", "cvss_facts_fetched_at",
    "kev_facts_source", "kev_facts_fetched_at",
)


def tri_state(value: Any) -> bool | None:
    return value if isinstance(value, bool) else None


def _timestamp(value: Any) -> datetime | None:
    try:
        stamp = datetime.fromisoformat(str(value).replace("Z", "+00:00"))
        return stamp if stamp.tzinfo else stamp.replace(tzinfo=timezone.utc)
    except (ValueError, TypeError):
        return None


def summarize_provenance(facts: dict) -> None:
    """A combined freshness claim is no newer than its oldest component."""
    metrics = [name for name, key in (("cvss", "cvss_score"), ("kev", "kev_listed"))
               if facts.get(key) is not None]
    if not metrics:
        return
    sources = {str(facts.get(f"{name}_facts_source") or "unknown") for name in metrics}
    stamps = [_timestamp(facts.get(f"{name}_facts_fetched_at")) for name in metrics]
    oldest = min(stamps) if all(stamps) else None
    facts["cve_facts_source"] = " + ".join(sorted(sources))
    facts["cve_facts_fetched_at"] = oldest.isoformat().replace("+00:00", "Z") if oldest else "unknown"
    stale = oldest is None or (datetime.now(timezone.utc) - oldest).total_seconds() > STALE_AFTER_DAYS * 86400
    if stale:
        facts["cve_facts_stale"] = True
    else:
        facts.pop("cve_facts_stale", None)


def scoped_facts(meta: dict, cves: list[str]) -> dict[str, dict]:
    """Legacy event facts have an unambiguous subject only for one CVE."""
    raw = meta.get("cve_facts")
    mapping = {str(key).strip().upper(): {k: v for k, v in value.items() if k in FACT_KEYS}
               for key, value in raw.items() if isinstance(value, dict)} if isinstance(raw, dict) else {}
    if len(cves) == 1 and cves[0] not in mapping:
        mapping[cves[0]] = {key: meta[key] for key in FACT_KEYS if key in meta}
        if "cvss_score" not in mapping[cves[0]] and meta.get("cvss_base_score") is not None:
            mapping[cves[0]]["cvss_score"] = meta["cvss_base_score"]
    result = {cve: dict(mapping.get(cve, {})) for cve in cves}
    for facts in result.values():
        if "kev_listed" in facts:
            facts["kev_listed"] = tri_state(facts["kev_listed"])
    return result


def aggregate_facts(mapping: dict[str, dict]) -> dict:
    """Policy-only aggregate: maximum score and three-valued KEV OR."""
    if len(mapping) == 1:
        return dict(next(iter(mapping.values())))
    result: dict[str, Any] = {}
    scores = []
    for cve, facts in sorted(mapping.items()):
        try:
            score = float(facts.get("cvss_score"))
        except (TypeError, ValueError):
            continue
        if 0 <= score <= 10:
            scores.append((score, cve, facts))
    if scores:
        score, _, highest = max(scores, key=lambda row: (row[0], row[1]))
        result["cvss_score"] = score
        if highest.get("cvss_version"):
            result["cvss_version"] = highest["cvss_version"]
    values = [tri_state(facts.get("kev_listed")) for facts in mapping.values()]
    if values:
        result["kev_listed"] = True if any(v is True for v in values) else (
            False if all(v is False for v in values) else None)
    if any(facts.get("cve_facts_stale") for facts in mapping.values()):
        result["cve_facts_stale"] = True
    return result


class CveCatalog:
    """Read-only, fail-soft. A missing or broken file is not an error."""

    def __init__(self, entries: dict[str, dict] | None = None, fetched_at: str = "",
                 source: str = "", path: str = ""):
        self.entries = entries or {}
        self.fetched_at = fetched_at
        self.source = source
        self.path = path

    # --- loading ---------------------------------------------------------

    @classmethod
    def load(cls, path: str | Path | None = None) -> "CveCatalog":
        path = str(path or DEFAULT_PATH)
        try:
            with open(path, encoding="utf-8") as handle:
                data = json.load(handle)
        except FileNotFoundError:
            # The expected state before the first refresh. Not a warning:
            # the platform is designed to work without it.
            logger.info("no CVE catalog; vulnerability facts stay unknown",
                        extra={"path": path})
            return cls(path=path)
        except (json.JSONDecodeError, OSError) as exc:
            # A corrupt catalog must not stop the pipeline. Unknown is a value
            # the policy understands; a crash is not.
            logger.warning("CVE catalog unreadable; vulnerability facts stay unknown",
                           extra={"path": path, "error": type(exc).__name__})
            return cls(path=path)

        raw = data.get("cves") if isinstance(data, dict) else None
        if not isinstance(raw, dict):
            logger.warning("CVE catalog has no 'cves' object; ignoring it",
                           extra={"path": path})
            return cls(path=path)

        entries = {}
        for key, value in raw.items():
            if isinstance(value, dict):
                entries[str(key).upper().strip()] = value
        return cls(entries=entries,
                   fetched_at=str(data.get("fetched_at") or ""),
                   source=str(data.get("source") or ""),
                   path=path)

    # --- freshness -------------------------------------------------------

    @property
    def age_days(self) -> float | None:
        if not self.fetched_at:
            return None
        try:
            then = datetime.fromisoformat(self.fetched_at.replace("Z", "+00:00"))
        except ValueError:
            return None
        if then.tzinfo is None:
            then = then.replace(tzinfo=timezone.utc)
        return (datetime.now(timezone.utc) - then).total_seconds() / 86400.0

    @property
    def is_stale(self) -> bool:
        age = self.age_days
        # No timestamp is treated as stale: an undatable catalog cannot be
        # trusted to say something is NOT in KEV.
        return True if age is None else age > STALE_AFTER_DAYS

    def __len__(self) -> int:
        return len(self.entries)

    # --- lookups ---------------------------------------------------------

    def get(self, cve: str) -> dict | None:
        return self.entries.get(str(cve).upper().strip()) if self.entries else None

    def cvss_of(self, cve: str) -> float | None:
        """The official base score, or None for "we do not know"."""
        entry = self.get(cve)
        if not entry:
            return None
        for key in ("cvss_score", "cvss_base_score", "baseScore"):
            value = entry.get(key)
            if value is None:
                continue
            try:
                score = float(value)
            except (TypeError, ValueError):
                continue
            # Outside the CVSS range the value is not a CVSS score, whatever
            # it is. Unknown beats wrong.
            if 0.0 <= score <= 10.0:
                return score
        return None

    def is_kev(self, cve: str) -> bool | None:
        """True / False / None, and None is NOT False.

        False requires an explicit boolean negative from the catalog. A CVSS
        entry alone is not KEV coverage. Missing, null and malformed KEV values
        remain unknown; historical negatives retain their original freshness.
        """
        entry = self.get(cve)
        if entry is None:
            return None
        return tri_state(entry.get("kev_listed"))

    def facts_for(self, cve: str) -> dict[str, Any]:
        """Everything known about one CVE, as meta keys. Empty if nothing is."""
        entry = self.get(cve)
        if entry is None:
            return {}
        facts: dict[str, Any] = {}
        score = self.cvss_of(cve)
        if score is not None:
            facts["cvss_score"] = score
            if entry.get("cvss_version"):
                facts["cvss_version"] = str(entry["cvss_version"])
        kev = self.is_kev(cve)
        if kev is not None:
            facts["kev_listed"] = kev
            if kev:
                # Provenance travels with the claim: an analyst reading
                # "urgent" must be able to see what made it urgent.
                for src, dst in (("kev_date_added", "kev_date_added"),
                                 ("kev_due_date", "kev_due_date"),
                                 ("kev_ransomware", "kev_ransomware_campaign")):
                    if entry.get(src) not in (None, ""):
                        facts[dst] = entry[src]
        if facts:
            for metric, key in (("cvss", "cvss_score"), ("kev", "kev_listed")):
                if key in facts:
                    facts[f"{metric}_facts_source"] = entry.get(f"{metric}_source", self.source) or "local-catalog"
                    facts[f"{metric}_facts_fetched_at"] = entry.get(f"{metric}_fetched_at", self.fetched_at) or "unknown"
            summarize_provenance(facts)
        return facts


_cached: CveCatalog | None = None
_cached_mtime: float | None = None


def get_catalog(path: str | Path | None = None) -> CveCatalog:
    """Process-wide catalog, reloaded when the file changes on disk.

    The config folder is a mount, so the file can be replaced under a running
    container. Reloading on mtime means a refresh takes effect without a
    restart, and costs one stat() per event.
    """
    global _cached, _cached_mtime
    target = str(path or DEFAULT_PATH)
    try:
        mtime = os.path.getmtime(target)
    except OSError:
        mtime = None
    if _cached is None or _cached.path != target or mtime != _cached_mtime:
        _cached = CveCatalog.load(target)
        _cached_mtime = mtime
        if len(_cached):
            logger.info("CVE catalog loaded",
                        extra={"entries": len(_cached), "fetched_at": _cached.fetched_at,
                               "stale": _cached.is_stale})
    return _cached


def reset_cache() -> None:
    """For tests, and for a tool that rewrites the catalog in-process."""
    global _cached, _cached_mtime
    _cached = None
    _cached_mtime = None
