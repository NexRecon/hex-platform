"""OpenCTI connector — entry point.

    RabbitMQ (osint.processed) -> STIX 2.1 bundle -> OpenCTI worker queue

This is a registered OpenCTI connector: pycti's OpenCTIConnectorHelper announces
it to the platform (so it shows up under Data > Connectors with its state), and
bundles are pushed to the worker queue rather than written through the API
directly. The worker handles ingestion, deduplication and retries.

Note on the design: standard connectors let the helper drive the loop
(helper.listen / schedule_iso). Ours is driven by OUR queue instead, so we run
our own consumer and call helper.send_stix2_bundle per event.
"""

from __future__ import annotations

import signal
import sys
import time
from typing import Any

from .config import ConnectorConfig, load_config
from .logger import get_logger, setup_logging
from .stix_mapper import StixMapper

logger = get_logger(__name__)


class EventForwarder:
    """Converts one canonical event and pushes it to OpenCTI.

    Kept free of RabbitMQ so it can be exercised with a fake helper in tests.
    """

    def __init__(self, config: ConnectorConfig, helper: Any) -> None:
        self.config = config
        self.helper = helper
        self.mapper = StixMapper(tlp=config.tlp, create_indicators=config.create_indicators)
        self.stats = {"received": 0, "sent": 0, "skipped_low_risk": 0, "failed": 0, "empty": 0}
        self._last_report = time.time()

    def handle(self, event: dict[str, Any]) -> bool:
        self.stats["received"] += 1
        event_id = event.get("id", "?")
        risk = event.get("risk") or {}
        score = int(risk.get("score", 0) or 0)

        # The same rails as the pipeline's should_publish(), for the same
        # reason. This is the SECOND gate: an event can clear the pipeline and
        # still be dropped here, so the protection has to exist in both places
        # or the trap simply moves one step downstream.
        #
        # A numeric threshold must never be able to delete something that
        # concerns a monitored asset, or something we could not assess.
        assessment = event.get("assessment") or {}
        applicability = str(assessment.get("asset_applicability", "unknown"))
        priority = str(assessment.get("handling_priority", "needs_verification"))
        severity = str(assessment.get("technical_severity", "unknown"))
        always_keep = (
            applicability in ("confirmed", "probable")
            or priority == "needs_verification"
            or severity == "unknown"
        )

        if score < self.config.min_risk and not always_keep:
            self.stats["skipped_low_risk"] += 1
            logger.debug("below risk threshold, skipped", extra={"event_id": event_id, "risk_score": score})
            self._maybe_report()
            return True  # not an error: deliberately filtered

        if not event.get("observables") and not event.get("title"):
            self.stats["empty"] += 1
            logger.warning("event carries nothing to import", extra={"event_id": event_id})
            self._maybe_report()
            return True

        try:
            bundle = self.mapper.build_bundle(event)
        except Exception as exc:  # noqa: BLE001
            self.stats["failed"] += 1
            logger.error(
                "STIX conversion failed",
                extra={"event_id": event_id, "error": str(exc)},
                exc_info=True,
            )
            return False  # dead-letter: a malformed event must not block the queue

        work_id = None
        friendly_name = f"{event.get('source', 'osint')} :: {event.get('title', event_id)}"[:200]
        try:
            if self.config.track_work:
                work_id = self.helper.api.work.initiate_work(self.helper.connect_id, friendly_name)

            self.helper.send_stix2_bundle(
                bundle,
                work_id=work_id,
                update=self.config.update_existing,
            )

            if work_id:
                self.helper.api.work.to_processed(work_id, "Imported by the OSINT pipeline connector")
        except Exception as exc:  # noqa: BLE001
            # OpenCTI being down is temporary — let the message be redelivered.
            self.stats["failed"] += 1
            logger.error("failed to send bundle to OpenCTI", extra={"event_id": event_id, "error": str(exc)})
            raise

        self.stats["sent"] += 1
        logger.info(
            "event sent to opencti",
            extra={
                "event_id": event_id,
                "source": event.get("source"),
                "risk_level": risk.get("level"),
                "risk_score": score,
                "observables": len(event.get("observables", [])),
                "work_id": work_id,
            },
        )
        self._maybe_report()
        return True

    def _maybe_report(self, every_seconds: int = 60) -> None:
        if time.time() - self._last_report >= every_seconds:
            logger.info("connector stats", extra=dict(self.stats))
            self._last_report = time.time()


def build_helper(config: ConnectorConfig) -> Any:
    """Instantiate pycti's helper. It registers the connector with OpenCTI and
    will retry internally until the platform answers."""
    from pycti import OpenCTIConnectorHelper

    # An empty dict makes pycti read everything from environment variables.
    return OpenCTIConnectorHelper({})


def main() -> int:
    config = load_config()
    setup_logging(config.log_level, config.log_format, config.service_name)

    from .consumer import Consumer

    logger.info(
        "connector starting",
        extra={
            "opencti_url": config.opencti_url,
            "connector_name": config.connector_name,
            "in_queue": config.rabbit.queue,
            "in_exchange": config.rabbit.exchange,
            "routing_key": config.rabbit.routing_key,
            "tlp": config.tlp,
            "min_risk": config.min_risk,
        },
    )

    helper = build_helper(config)
    logger.info("registered with opencti", extra={"connector_id": helper.connect_id})

    forwarder = EventForwarder(config, helper)
    consumer = Consumer(config.rabbit, forwarder.handle)

    def shutdown(signum, _frame) -> None:  # noqa: ANN001
        logger.info("shutdown signal received", extra={"signal": signum})
        consumer.stop()

    signal.signal(signal.SIGTERM, shutdown)
    signal.signal(signal.SIGINT, shutdown)

    consumer.connect()
    try:
        consumer.start()
    finally:
        logger.info("final stats", extra=dict(forwarder.stats))
        logger.info("connector stopped")
    return 0


if __name__ == "__main__":
    sys.exit(main())
