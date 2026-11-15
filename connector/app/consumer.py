"""Consumes processed events from the pipeline's output exchange.

The queue is declared durable and bound here, which is what makes events stop
being discarded: from the moment this connector runs once, RabbitMQ keeps
routing pipeline output into connector.in even while the connector is down.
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

Handler = Callable[[dict], bool]  # return False -> dead-letter instead of ack


class Consumer:
    def __init__(self, config: RabbitConfig, handler: Handler) -> None:
        self.config = config
        self.handler = handler
        self.connection: pika.BlockingConnection | None = None
        self.channel = None
        self._stopping = False
        self.consumed = 0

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
                    "connected to rabbitmq",
                    extra={"queue": self.config.queue, "exchange": self.config.exchange, "attempt": attempt},
                )
                return
            except AMQPConnectionError as exc:
                last_error = exc
                wait = min(delay * attempt, 30)
                logger.warning("rabbitmq not ready, retrying", extra={"attempt": attempt, "wait_seconds": wait})
                time.sleep(wait)
        raise RuntimeError(f"could not connect to RabbitMQ after {max_retries} attempts: {last_error}")

    def _declare(self) -> None:
        cfg = self.config
        self.channel.exchange_declare(exchange=cfg.exchange, exchange_type="topic", durable=True)
        self.channel.exchange_declare(exchange=cfg.dlq_exchange, exchange_type="topic", durable=True)

        # The dead-letter queue has to exist and be bound BEFORE anything is
        # dead-lettered. RabbitMQ silently discards a message published to an
        # exchange with no matching queue, so without this an event that could
        # not be converted would vanish with nothing left to inspect.
        self.channel.queue_declare(queue=cfg.dlq_queue, durable=True)
        self.channel.queue_bind(
            queue=cfg.dlq_queue, exchange=cfg.dlq_exchange, routing_key=cfg.dlq_routing_key
        )

        self.channel.queue_declare(
            queue=cfg.queue,
            durable=True,
            arguments={
                "x-dead-letter-exchange": cfg.dlq_exchange,
                "x-dead-letter-routing-key": cfg.dlq_routing_key,
            },
        )
        self.channel.queue_bind(queue=cfg.queue, exchange=cfg.exchange, routing_key=cfg.routing_key)
        self.channel.basic_qos(prefetch_count=cfg.prefetch)

    # --- consuming ----------------------------------------------------------

    def _on_message(self, channel, method, properties, body: bytes) -> None:  # noqa: ANN001
        self.consumed += 1
        try:
            event = json.loads(body.decode("utf-8", errors="replace"))
        except json.JSONDecodeError as exc:
            logger.warning("message is not valid JSON, dropping", extra={"error": str(exc)})
            channel.basic_ack(delivery_tag=method.delivery_tag)
            return

        try:
            ok = self.handler(event)
        except Exception as exc:  # noqa: BLE001
            # Retry once (redelivered tells us whether we already tried), then
            # let RabbitMQ dead-letter it rather than spinning forever.
            requeue = not method.redelivered
            logger.error(
                "handler raised",
                extra={"error": str(exc), "requeue": requeue, "event_id": event.get("id")},
                exc_info=True,
            )
            channel.basic_nack(delivery_tag=method.delivery_tag, requeue=requeue)
            return

        if ok:
            channel.basic_ack(delivery_tag=method.delivery_tag)
        else:
            channel.basic_nack(delivery_tag=method.delivery_tag, requeue=False)

    def start(self) -> None:
        while not self._stopping:
            try:
                if self.connection is None or self.connection.is_closed:
                    self.connect()
                self.channel.basic_consume(queue=self.config.queue, on_message_callback=self._on_message)
                logger.info("waiting for processed events", extra={"queue": self.config.queue})
                self.channel.start_consuming()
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
