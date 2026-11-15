"""Base contract every collector implements.

A collector's only job is to return raw records from its source. It does not
build envelopes, validate, retry or deduplicate - that is the ingestion layer's
job (see ingestion/README.md), and keeping it out of here is what stops five
connectors from growing five slightly different delivery paths.

Every collector ships disabled. Phase 1 rules in docs/security.md require an
explicit opt-in per source, so `enabled` defaults to False and is read from
`COLLECTOR_<NAME>_ENABLED`.
"""
import logging
import os
from abc import ABC, abstractmethod

log = logging.getLogger("collector")


class CollectorError(Exception):
    """A collector failed in a way the runner should report but survive."""


class Collector(ABC):
    #: short id, used in env vars, provenance and MinIO prefixes
    name = "unnamed"
    #: ingestion data_type this collector produces
    data_type = "IOC"
    #: human description shown by `runner --list`
    description = ""
    #: True when the source needs network egress (blocked unless opted in)
    needs_network = True

    def __init__(self, env=None):
        self.env = env or os.environ
        self.config = self.load_config()
        #: sources that failed during the current fetch(); reset by the runner
        self.source_errors = []

    # ------------------------------------------------------------- config

    def var(self, suffix, default=None):
        return self.env.get(f"COLLECTOR_{self.name.upper()}_{suffix}", default)

    def load_config(self):
        """Override to read extra settings. Called once at construction."""
        return {}

    @property
    def enabled(self):
        return str(self.var("ENABLED", "false")).strip().lower() in ("1", "true", "yes", "on")

    @property
    def interval(self):
        return int(self.var("INTERVAL_SECONDS", "900"))

    # ------------------------------------------------------------- collect

    @abstractmethod
    def fetch(self):
        """Return a list of raw record dicts, exactly as the source gave them.

        Raise CollectorError for an expected failure (source down, bad
        credentials). The runner logs it and moves to the next collector.
        When one of several sources fails, call source_failed() and go on.
        """

    def source_failed(self, source, error):
        """Record one source failing without abandoning the others.

        Swallowing it in fetch() alone made a collector whose every source was
        unreachable report status=ok with nothing collected; the runner puts
        these into the run record instead.
        """
        log.error("%s: source %s failed: %s", self.name, source, error)
        self.source_errors.append({"source": str(source),
                                   "error": f"{type(error).__name__}: {error}"})

    def derive(self, records):
        """Extra record sets derived from what was collected.

        Content collectors use this to hand back the IOCs found inside a page
        as their own records, so each indicator gets a real envelope with its
        own deterministic event_id while the page itself stays intact in its
        own record. Returns [(data_type, records), ...].
        """
        return []

    def prepare_for_storage(self, records):
        """Return the content-safe form persisted as the source record.

        Derivation runs before this hook, so a collector can extract indicators
        from text while applying a stricter retention policy to the stored item.
        """
        return records

    def source_for(self, record):
        """Which feed a record came from. Override when one collector covers many."""
        return record.get("source") or self.name

    def origin(self):
        """Human-readable reference stored in provenance.source_ref."""
        return f"collector://{self.name}"

    def __repr__(self):
        return f"<{type(self).__name__} name={self.name} enabled={self.enabled}>"
