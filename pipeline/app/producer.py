"""Publishes processed events to the next stage (the OpenCTI connector).

Messages are published persistent, to a topic exchange, so the connector can
be restarted without losing anything and new consumers (Elasticsearch shipper,
alerting) can bind to the same exchange later without touching this code.
"""

from __future__ import annotations

import json
from typing import Any, Callable

import pika

from .config import RabbitConfig
from .logger import get_logger

logger = get_logger(__name__)


class Producer:
    def __init__(self, config: RabbitConfig, channel: Any = None) -> None:
        self.config = config
        self._channel = channel
        self._channel_provider: Callable[[], Any] | None = None
        self._connection = None
        self._owns_connection = channel is None
        self.published = 0
        self.dead_lettered = 0

    def _resolve_channel(self) -> Any:
        """Where the live channel comes from.

        When the producer shares the consumer's channel, it must ask for it
        every time instead of holding a reference: the consumer builds a NEW
        channel each time it reconnects to RabbitMQ, and a cached one would be
        closed for good after the first blip — every later publish would fail
        and events would stop reaching the connector with only a log line to
        show for it.
        """
        if self._channel_provider is not None:
            return self._channel_provider()
        return self._channel

    # --- connection ---------------------------------------------------------

    def connect(self) -> None:
        if self._channel is not None:
            self.declare()
            return
        params = pika.URLParameters(self.config.url)
        params.heartbeat = self.config.heartbeat
        self._connection = pika.BlockingConnection(params)
        self._channel = self._connection.channel()
        self.declare()
        logger.info("producer connected", extra={"exchange": self.config.out_exchange})

    def declare(self) -> None:
        channel = self._resolve_channel()
        channel.exchange_declare(
            exchange=self.config.out_exchange, exchange_type="topic", durable=True
        )
        channel.exchange_declare(
            exchange=self.config.dlq_exchange, exchange_type="topic", durable=True
        )
        channel.queue_declare(queue=self.config.dlq_queue, durable=True)
        channel.queue_bind(
            queue=self.config.dlq_queue,
            exchange=self.config.dlq_exchange,
            routing_key=self.config.dlq_routing_key,
        )

    def attach(self, channel: Any) -> None:
        """Reuse a fixed channel (pika channels are not thread-safe)."""
        self._channel = channel
        self._channel_provider = None
        self._owns_connection = False
        self.declare()

    def attach_provider(self, provider: Callable[[], Any]) -> None:
        """Reuse the consumer's channel, looked up fresh on every publish so a
        reconnect cannot leave this producer holding a closed channel."""
        self._channel_provider = provider
        self._owns_connection = False
        self.declare()

    # --- publishing ---------------------------------------------------------

    def _publish(self, exchange: str, routing_key: str, payload: dict[str, Any], headers: dict | None = None) -> bool:
        channel = self._resolve_channel()
        if channel is None:
            logger.error("producer has no channel")
            return False
        try:
            channel.basic_publish(
                exchange=exchange,
                routing_key=routing_key,
                body=json.dumps(payload, ensure_ascii=False, default=str).encode("utf-8"),
                properties=pika.BasicProperties(
                    content_type="application/json",
                    delivery_mode=2,  # persistent
                    headers=headers or {},
                ),
            )
            return True
        except Exception as exc:  # noqa: BLE001
            logger.error("publish failed", extra={"error": str(exc), "exchange": exchange})
            return False

    def publish_event(self, event_dict: dict[str, Any]) -> bool:
        """Routing key carries source and risk so consumers can filter cheaply."""
        source = event_dict.get("source", "unknown")
        level = (event_dict.get("risk") or {}).get("level", "info")
        routing_key = f"{self.config.out_routing_key}.{source}.{level}"
        ok = self._publish(
            self.config.out_exchange,
            routing_key,
            event_dict,
            headers={"source": source, "risk_level": level, "event_type": event_dict.get("event_type")},
        )
        if ok:
            self.published += 1
            logger.info(
                "event published",
                extra={
                    "event_id": event_dict.get("id"),
                    "source": source,
                    "risk_level": level,
                    "risk_score": (event_dict.get("risk") or {}).get("score"),
                    "observables": len(event_dict.get("observables", [])),
                },
            )
        return ok

    def publish_dead_letter(self, raw_body: str, reason: str) -> bool:
        ok = self._publish(
            self.config.dlq_exchange,
            self.config.dlq_routing_key,
            {"reason": reason, "body": raw_body[:65535]},
            headers={"reason": reason[:255]},
        )
        if ok:
            self.dead_lettered += 1
            logger.warning("message dead-lettered", extra={"reason": reason})
        return ok

    def close(self) -> None:
        if self._owns_connection and self._connection is not None:
            try:
                self._connection.close()
            except Exception:  # noqa: BLE001
                pass
