"""Configuration from environment variables.

Two groups:
  - RABBITMQ_* / CONNECTOR_IN_* : where processed events are read from
  - OPENCTI_* / CONNECTOR_*     : what pycti needs to register and push bundles
"""

from __future__ import annotations

import os
from dataclasses import dataclass, field


def _env(key: str, default: str = "") -> str:
    value = os.getenv(key)
    return default if value is None or value == "" else value


def _env_int(key: str, default: int) -> int:
    try:
        return int(_env(key, str(default)))
    except ValueError:
        return default


def _env_bool(key: str, default: bool) -> bool:
    return _env(key, "true" if default else "false").strip().lower() in ("1", "true", "yes", "on")


@dataclass(frozen=True)
class RabbitConfig:
    host: str = field(default_factory=lambda: _env("RABBITMQ_HOST", "rabbitmq"))
    port: int = field(default_factory=lambda: _env_int("RABBITMQ_PORT", 5672))
    user: str = field(default_factory=lambda: _env("RABBITMQ_USER", "guest"))
    password: str = field(default_factory=lambda: _env("RABBITMQ_PASSWORD", "guest"))
    vhost: str = field(default_factory=lambda: _env("RABBITMQ_VHOST", "/"))

    # Bound to the exchange the pipeline publishes on.
    exchange: str = field(default_factory=lambda: _env("CONNECTOR_IN_EXCHANGE", "osint.processed"))
    queue: str = field(default_factory=lambda: _env("CONNECTOR_IN_QUEUE", "connector.in"))
    # 'processed.event.#' takes everything. Narrow it to filter, e.g.
    # 'processed.event.*.critical' for critical events only.
    routing_key: str = field(default_factory=lambda: _env("CONNECTOR_IN_ROUTING_KEY", "processed.event.#"))

    dlq_exchange: str = field(default_factory=lambda: _env("CONNECTOR_DLQ_EXCHANGE", "osint.dead"))
    dlq_queue: str = field(default_factory=lambda: _env("CONNECTOR_DLQ_QUEUE", "connector.dead"))
    dlq_routing_key: str = field(default_factory=lambda: _env("CONNECTOR_DLQ_ROUTING_KEY", "dead.connector"))

    prefetch: int = field(default_factory=lambda: _env_int("CONNECTOR_PREFETCH", 10))
    heartbeat: int = field(default_factory=lambda: _env_int("RABBITMQ_HEARTBEAT", 60))

    @property
    def url(self) -> str:
        from urllib.parse import quote

        return (
            f"amqp://{quote(self.user, safe='')}:{quote(self.password, safe='')}"
            f"@{self.host}:{self.port}/{quote(self.vhost, safe='')}"
        )


@dataclass(frozen=True)
class ConnectorConfig:
    rabbit: RabbitConfig = field(default_factory=RabbitConfig)

    # STIX conversion
    tlp: str = field(default_factory=lambda: _env("CONNECTOR_TLP", "amber"))
    create_indicators: bool = field(default_factory=lambda: _env_bool("CONNECTOR_CREATE_INDICATORS", True))
    min_risk: int = field(default_factory=lambda: _env_int("CONNECTOR_MIN_RISK", 0))
    update_existing: bool = field(default_factory=lambda: _env_bool("CONNECTOR_UPDATE_EXISTING", True))

    # A "work" shows the import in OpenCTI's UI under the connector. Useful in a
    # lab, noisy at volume: one work entry per event.
    track_work: bool = field(default_factory=lambda: _env_bool("CONNECTOR_TRACK_WORK", True))

    log_level: str = field(default_factory=lambda: _env("CONNECTOR_LOG_LEVEL", "INFO"))
    log_format: str = field(default_factory=lambda: _env("LOG_FORMAT", "json"))
    service_name: str = field(default_factory=lambda: _env("SERVICE_NAME", "connector"))

    # Read only for the startup log line; pycti reads these itself.
    opencti_url: str = field(default_factory=lambda: _env("OPENCTI_URL", "http://opencti:8080"))
    connector_name: str = field(default_factory=lambda: _env("CONNECTOR_NAME", "OSINT Pipeline"))


def load_config() -> ConnectorConfig:
    return ConnectorConfig()
