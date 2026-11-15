"""Consumes collector events from RabbitMQ.

Uses a blocking connection with manual acks and a prefetch window: a message is
acked only after it has been fully processed, so a crash mid-event means the
message is redelivered, not lost. Connection loss is retried with backoff
because RabbitMQ usually starts slower than this container.
"""

from __future__ import annotations

import json
import time
from typing import Any, Callable

import pika
from pika.exceptions import AMQPConnectionError, AMQPError

from .config import RabbitConfig
from .logger import get_logger

logger = get_logger(__name__)

# handler(payload, raw_body) -> True to ack, False to dead-letter
Handler = Callable[[Any, str], bool]


class Consumer:
    def __init__(
        self,
        config: RabbitConfig,
        handler: Handler,
        on_idle: "Callable[[], None] | None" = None,
        idle_seconds: float = 30.0,
    ) -> None:
        self.config = config
        self.handler = handler
        self.connection: pika.BlockingConnection | None = None
        self.channel = None
        self._stopping = False
        self.consumed = 0
        # Periodic work, run from the consume loop itself.
        #
        # An earlier attempt used pika's call_later to schedule a callback.
        # That put the periodic work inside the AMQP event loop, where it was
        # invisible, hard to test and -- for reasons never established -- did
        # not fire. Replaced by process_data_events(time_limit=...) in a plain
        # while loop: messages are still delivered by the same callback, but
        # control returns here on a known cadence, so periodic work is just
        # the next line of an ordinary loop. Nothing hidden, trivially testable.
        self._on_idle = on_idle
        self._idle_seconds = idle_seconds

    # --- connection ---------------------------------------------------------

    def connect(self, max_retries: int = 30, delay: float = 3.0) -> None:
        params = pika.URLParameters(self.config.url)
        params.heartbeat = self.config.heartbeat
        params.blocked_connection_timeout = 300

        last_error: Exception | None = None
        for attempt in range(1, max_retries + 1):
            try:
                self.connection = pika.BlockingConnection(params)
                self.channel = self.connection.channel()
                self._declare()
                logger.info(
                    "consumer connected",
                    extra={"host": self.config.host, "queue": self.config.in_queue, "attempt": attempt},
                )
                return
            except AMQPConnectionError as exc:
                last_error = exc
                wait = min(delay * attempt, 30)
                logger.warning(
                    "rabbitmq not ready, retrying",
                    extra={"attempt": attempt, "wait_seconds": wait, "error": str(exc)},
                )
                time.sleep(wait)
        raise RuntimeError(f"could not connect to RabbitMQ after {max_retries} attempts: {last_error}")

    def _declare(self) -> None:
        cfg = self.config
        self.channel.exchange_declare(exchange=cfg.in_exchange, exchange_type="topic", durable=True)
        self.channel.queue_declare(
            queue=cfg.in_queue,
            durable=True,
            arguments={
                "x-dead-letter-exchange": cfg.dlq_exchange,
                "x-dead-letter-routing-key": cfg.dlq_routing_key,
            },
        )
        self.channel.queue_bind(
            queue=cfg.in_queue, exchange=cfg.in_exchange, routing_key=cfg.in_routing_key
        )
        self.channel.basic_qos(prefetch_count=cfg.prefetch)

    # --- consuming ----------------------------------------------------------

    def _on_message(self, channel, method, properties, body: bytes) -> None:  # noqa: ANN001
        raw_body = body.decode("utf-8", errors="replace")
        self.consumed += 1
        try:
            payload = json.loads(raw_body)
        except json.JSONDecodeError as exc:
            logger.warning("message is not valid JSON", extra={"error": str(exc)})
            channel.basic_ack(delivery_tag=method.delivery_tag)  # never requeue malformed JSON
            self.handler(None, raw_body)
            return

        try:
            self.handler(payload, raw_body)
            channel.basic_ack(delivery_tag=method.delivery_tag)
        except Exception as exc:  # noqa: BLE001
            # Requeue once (redelivered flag tells us if we already tried).
            requeue = not method.redelivered
            logger.error(
                "handler raised, nacking message",
                extra={"error": str(exc), "requeue": requeue},
                exc_info=True,
            )
            channel.basic_nack(delivery_tag=method.delivery_tag, requeue=requeue)

    def _consume_loop(self) -> None:
        """Deliver messages, and hand control back on a fixed cadence.

        `process_data_events(time_limit=N)` returns after N seconds whether or
        not anything arrived, which is what makes the periodic work below both
        reliable and easy to see. `start_consuming()` never returns, so nothing
        could be run alongside it without a scheduled callback.
        """
        while not self._stopping:
            self.connection.process_data_events(time_limit=self._idle_seconds)
            if self._on_idle is None or self._stopping:
                continue
            try:
                self._on_idle()
            except Exception as exc:  # noqa: BLE001
                # Periodic work must never take the consumer down with it.
                logger.warning("periodic task failed", extra={"error": str(exc)}, exc_info=True)

    def start(self) -> None:
        """Blocking consume loop; reconnects on connection failure."""
        while not self._stopping:
            try:
                if self.connection is None or self.connection.is_closed:
                    self.connect()
                self.channel.basic_consume(queue=self.config.in_queue, on_message_callback=self._on_message)
                logger.info("waiting for events", extra={"queue": self.config.in_queue})
                self._consume_loop()
            except (AMQPConnectionError, AMQPError) as exc:
                if self._stopping:
                    break
                logger.warning("connection lost, reconnecting", extra={"error": str(exc)})
                self.connection = None
                time.sleep(5)
            except KeyboardInterrupt:
                break

    def stop(self) -> None:
        self._stopping = True
        try:
            if self.channel is not None and self.channel.is_open:
                self.channel.stop_consuming()
            if self.connection is not None and self.connection.is_open:
                self.connection.close()
        except Exception:  # noqa: BLE001
            pass
        logger.info("consumer stopped", extra={"consumed": self.consumed})
