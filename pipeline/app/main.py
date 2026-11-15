"""Pipeline entry point.

Wires the stages together and runs the service:

    RabbitMQ -> validate raw -> normalize -> validate event -> dedup
             -> enrich -> risk score -> store (Mongo/MinIO) -> publish

Anything that cannot be turned into a usable event is dead-lettered with a
reason instead of being dropped silently, so nothing disappears without a trace.
"""

from __future__ import annotations

import json
import os
import signal
import sys
import time
from typing import Any

from .assessment import AssessmentEngine, PolicyError
from .notify import Notifier
from .config import PipelineConfig, load_config
from .dedup import Deduplicator
from .enrichment import enrich
from .logger import get_logger, setup_logging
from .normalizers import known_sources, normalize
from .redaction import redact, redact_text
from .risk_engine import RiskEngine
from .schema import now_iso
from .storage import Storage
from .validator import (
    RawMessageError,
    is_publishable,
    set_lab_mode,
    validate_event,
    validate_raw,
)

logger = get_logger(__name__)


def should_publish(event, config) -> tuple[bool, str]:
    """Decide whether a processed event goes to the OpenCTI connector.

    THIS IS WHERE THE 40 FLOOR WENT.
    ---------------------------------
    risk_engine.py used to raise any asset-matching event to 40 so a threshold
    could not filter it away. That protected the right thing in the wrong
    place: it also destroyed the difference between a passing mention and a
    confirmed exposure, because both ended up on the same floor.

    The protection belongs here, as rails on the drop decision, stated as
    facts about the finding rather than as a number:

      * anything that concerns a monitored asset is published, always;
      * anything we could not assess is published, always.

    So MIN_RISK_TO_PUBLISH can be set to whatever an operator wants and it
    still cannot silently delete our own asset matches or our unknowns. Both
    gates are 0 today, which is the only reason that trap never fired.

    Returns (publish, reason) - the reason is logged, so a dropped event can
    always be explained.
    """
    if not is_publishable(event):
        return False, "no usable content"

    a = getattr(event, "assessment", None)
    if a is not None:
        if a.asset_applicability in ("confirmed", "probable"):
            return True, f"concerns a monitored asset ({a.asset_applicability})"
        if a.handling_priority == "needs_verification":
            return True, "needs verification - never dropped unseen"
        if a.technical_severity == "unknown":
            return True, "severity could not be determined"

    if event.risk.score < config.min_risk_to_publish:
        return False, f"risk {event.risk.score} below MIN_RISK_TO_PUBLISH={config.min_risk_to_publish}"
    return True, "ok"


class PublishFailed(RuntimeError):
    """Raised when a processed event could not be handed to the next stage.

    The consumer turns this into a nack-with-requeue, so the event gets another
    attempt instead of disappearing after a successful-looking ack.
    """


class EventProcessor:
    """One message in, one decision out. Kept free of I/O plumbing so it can be
    unit-tested without RabbitMQ (see tests/test_pipeline.py)."""

    def __init__(self, config: PipelineConfig, storage: Storage, producer: Producer) -> None:
        self.config = config
        self.storage = storage
        self.producer = producer
        self.dedup = Deduplicator(storage=storage, ttl_days=config.dedup_ttl_days)
        self.risk_engine = RiskEngine(config.load_assets())
        # A broken policy file must not take the pipeline down: findings would
        # stop flowing over a JSON typo. It degrades to "no engine", every
        # event reads unknown / needs_verification, and the publish rail below
        # keeps everything. Loud in the log, nothing lost.
        self.assessment_engine = None
        try:
            self.assessment_engine = AssessmentEngine.from_file(config.assessment_policy_file)
            logger.info(
                "assessment policy loaded",
                extra={"policy_file": config.assessment_policy_file,
                       "policy_version": self.assessment_engine.policy.version},
            )
        except PolicyError as exc:
            logger.error(
                "assessment policy unusable - every event will read as unknown and be kept",
                extra={"policy_file": config.assessment_policy_file, "error": str(exc)},
            )
        # Channels are read from the environment; with none configured this is
        # a no-op that logs once per event rather than failing.
        try:
            self.notifier = Notifier(db=getattr(storage, "_db", None))
        except Exception as exc:
            self.notifier = None
            logger.warning("notifier unavailable", extra={"error": type(exc).__name__})

        self._assets_signature = config.assets_signature()
        self._assets_checked = time.time()
        self.stats = {
            "received": 0,
            "processed": 0,
            "duplicates": 0,
            "dead_lettered": 0,
            "filtered": 0,
            "published": 0,
            "failed_publish": 0,
            "heartbeats": 0,
        }
        self._last_report = time.time()

    # --- the pipeline -------------------------------------------------------

    def process(self, payload: Any, raw_body: str = "") -> bool:
        self.stats["received"] += 1
        self.reload_assets_if_changed()

        # 1. raw shape check
        try:
            raw = validate_raw(payload)
        except RawMessageError as exc:
            self.stats["dead_lettered"] += 1
            body = raw_body or json.dumps(payload, default=str)
            # A malformed message can still carry a credential; the dead-letter
            # queue is inspected by hand, so it must not hold one.
            self.producer.publish_dead_letter(redact_text(body), str(exc))
            return False

        # 2. normalize into the canonical schema
        try:
            event = normalize(raw)
        except Exception as exc:  # noqa: BLE001
            self.stats["dead_lettered"] += 1
            self.producer.publish_dead_letter(
                redact_text(raw_body, source=str(raw.get("source", ""))),
                f"normalization failed: {exc}",
            )
            logger.error("normalization failed", extra={"error": str(exc)}, exc_info=True)
            return False

        # 3. validate the normalized event and drop junk observables
        event = validate_event(event)

        # 4. duplicate suppression
        if self.dedup.is_duplicate(event):
            self.stats["duplicates"] += 1
            return True

        # 5. enrichment
        event = enrich(event)

        # 6. business risk, then the four-field assessment.
        # Order matters: applicability is derived from what the risk engine
        # matched, so the assessment runs second.
        event = self.risk_engine.score(event)
        if self.assessment_engine is not None:
            event.assessment = self.assessment_engine.assess(event)
        event.processed_at = now_iso()

        # 7. archive the raw payload, then persist the processed event.
        # Redact first: the archive exists to allow reprocessing, and no rule
        # change will ever need the plaintext password back.
        if self.config.store_raw:
            safe_raw, redacted_count = redact(raw, event.source)
            if redacted_count:
                logger.info(
                    "secrets redacted before archiving",
                    extra={"event_id": event.id, "source": event.source, "fields": redacted_count},
                )
            event.raw_ref = self.storage.save_raw(event.id, event.source, safe_raw)
        event_dict = event.to_dict()
        # Only evidence references, never plaintext evidence, enter the event.
        if isinstance(raw.get('evidence_ref'), str):
            event_dict['meta']['evidence_ref'] = raw['evidence_ref']
            event_dict['meta']['evidence_available_at'] = raw.get('evidence_available_at', '')
        if hasattr(self.storage, 'classify_event'):
            event_dict = self.storage.classify_event(event_dict)
        self.storage.save_event(event_dict)

        # 7b. tell someone, if this is one of the few that warrants it.
        #
        # AFTER save_event on purpose: a finding must be recorded before anyone
        # is told about it, so the link in the message always resolves. And the
        # notifier swallows its own failures (see notify.py) - a channel being
        # down must never stop an event from being published.
        if self.notifier is not None:
            self.notifier.notify(event_dict)

        # 8. publish for the OpenCTI connector
        self.stats["processed"] += 1
        publish, why = should_publish(event, self.config)
        if not publish:
            self.stats["filtered"] += 1
            logger.debug(
                "event not published",
                extra={"event_id": event.id, "reason": why, "risk_score": event.risk.score},
            )
        elif self.producer.publish_event(event_dict):
            self.stats["published"] += 1
        else:
            # The event is stored but never reached the connector. Acking here
            # would lose it for good, and a plain redelivery would be dropped by
            # dedup as a duplicate of this very attempt — so undo the dedup mark
            # first, then raise to have RabbitMQ redeliver it.
            self.dedup.forget(event)
            self.stats["failed_publish"] += 1
            raise PublishFailed(f"could not publish event {event.id} to {self.config.rabbit.out_exchange}")

        return True

    def heartbeat(self) -> None:
        """Proof of life, on a cadence the operator chooses.

        The stats line is emitted on EVERY heartbeat, not on a second timer of
        its own. When the two intervals were independent (heartbeat 30s, report
        60s) the service produced no output at all for the first minute, so
        "it reports in every 30 seconds" was simply untrue and the wiring check
        was right to fail. One interval, one guarantee.
        """
        self.stats["heartbeats"] += 1
        # Cheap, and it means a config fixed while the queue is empty is live
        # before the next leak rather than on it.
        self.reload_assets_if_changed()
        self._report()

    def reload_assets_if_changed(self, every_seconds: int = 5) -> bool:
        """Pick up asset changes without a restart.

        CHECKED WHEN A MESSAGE ARRIVES, ON PURPOSE.

        An earlier version ran this from a background timer so that even an
        idle pipeline would reload. That was solving a problem that does not
        exist: a stale asset list can only mis-score an event, and an event
        arriving IS a message. With nothing arriving there is nothing to score
        wrongly, so nothing to be late about.

        Dropping the timer removed a whole class of failure -- scheduling
        inside the AMQP loop, a mechanism with no visible output, and a test
        that had to wait a minute to find out. What is left is two stat() calls
        on the arrival path, which is cheap and easy to reason about.
        """
        now = time.time()
        if now - self._assets_checked < every_seconds:
            return False
        self._assets_checked = now

        signature = self.config.assets_signature()
        if signature == self._assets_signature:
            return False

        self._assets_signature = signature
        self.risk_engine = RiskEngine(self.config.load_assets())
        logger.info(
            "monitored assets reloaded",
            extra={"monitored_assets": self.risk_engine.total_assets},
        )
        return True

    def _report(self) -> None:
        """Always logs. The caller owns the cadence -- see heartbeat()."""
        extra = {**self.stats, **self.storage.health(),
                 "monitored_assets": self.risk_engine.total_assets}
        # A broken asset file is the failure that looks like silence, so it
        # rides along on every stats line until it is fixed.
        if self.config.asset_errors:
            extra["asset_errors"] = list(self.config.asset_errors)
        logger.info("pipeline stats", extra=extra)
        self._last_report = time.time()


def main() -> int:
    # Imported here, not at module level: EventProcessor above is pure logic and
    # must stay importable without pika, so tools/run_local_demo.py and the unit
    # tests run on a bare Python install with nothing to pip install.
    from .consumer import Consumer
    from .producer import Producer

    config = load_config()
    setup_logging(config.log_level, config.log_format, config.service_name)
    set_lab_mode(config.lab_mode)

    logger.info(
        "pipeline starting",
        extra={
            "rabbit_host": config.rabbit.host,
            "in_queue": config.rabbit.in_queue,
            "out_exchange": config.rabbit.out_exchange,
            "lab_mode": config.lab_mode,
            "known_sources": known_sources(),
        },
    )
    if config.lab_mode:
        logger.info(
            "LAB_MODE on: only RFC 5737 ranges and .example/.test suffixes are accepted; "
            "real-world indicators (including .onion) will be dropped"
        )

    storage = Storage(config.mongo, config.minio)
    storage.connect()

    consumer_holder: dict[str, Consumer] = {}

    def shutdown(signum, _frame) -> None:  # noqa: ANN001
        logger.info("shutdown signal received", extra={"signal": signum})
        consumer = consumer_holder.get("consumer")
        if consumer is not None:
            consumer.stop()

    signal.signal(signal.SIGTERM, shutdown)
    signal.signal(signal.SIGINT, shutdown)

    producer = Producer(config.rabbit)
    processor_holder: dict[str, EventProcessor] = {}

    def handle(payload: Any, raw_body: str) -> bool:
        processor = processor_holder["processor"]
        return processor.process(payload, raw_body)

    def heartbeat() -> None:
        """Runs every idle_seconds, busy or not.

        Asset reloading does NOT depend on this -- that rides on message
        arrival, which is the only moment a stale list can do harm. What this
        gives is proof of life: without it an idle pipeline logs nothing at
        all, and 'quiet because there are no leaks' looks exactly like 'dead
        three hours ago'.
        """
        processor = processor_holder.get("processor")
        if processor is not None:
            processor.heartbeat()

    consumer = Consumer(
        config.rabbit, handle,
        on_idle=heartbeat,
        idle_seconds=float(os.getenv("PIPELINE_HEARTBEAT_SECONDS", "30")),
    )
    consumer_holder["consumer"] = consumer
    consumer.connect()

    # Share the consumer's channel: one connection, one thread, no races.
    # Passed as a lookup, not a reference — see Producer._resolve_channel: the
    # consumer replaces its channel on every reconnect.
    producer.attach_provider(lambda: consumer.channel)
    processor_holder["processor"] = EventProcessor(config, storage, producer)

    try:
        consumer.start()
    finally:
        processor = processor_holder.get("processor")
        if processor is not None:
            logger.info("final stats", extra=processor.stats)
        producer.close()
        storage.close()
        logger.info("pipeline stopped")
    return 0


if __name__ == "__main__":
    sys.exit(main())
