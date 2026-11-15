"""Central configuration, read from environment variables.

Every setting has a sane default so the pipeline can boot in a local
docker-compose stack without a .env file.
"""

from __future__ import annotations

import json
import os
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from .logger import get_logger

logger = get_logger(__name__)


def _env(key: str, default: str) -> str:
    value = os.getenv(key)
    return default if value is None or value == "" else value


def _env_int(key: str, default: int) -> int:
    try:
        return int(_env(key, str(default)))
    except ValueError:
        return default


def _env_bool(key: str, default: bool) -> bool:
    return _env(key, "true" if default else "false").strip().lower() in (
        "1",
        "true",
        "yes",
        "on",
    )


@dataclass(frozen=True)
class RabbitConfig:
    host: str = field(default_factory=lambda: _env("RABBITMQ_HOST", "rabbitmq"))
    port: int = field(default_factory=lambda: _env_int("RABBITMQ_PORT", 5672))
    user: str = field(default_factory=lambda: _env("RABBITMQ_USER", "guest"))
    password: str = field(default_factory=lambda: _env("RABBITMQ_PASSWORD", "guest"))
    vhost: str = field(default_factory=lambda: _env("RABBITMQ_VHOST", "/"))

    # Input: what collectors publish to.
    in_exchange: str = field(default_factory=lambda: _env("PIPELINE_IN_EXCHANGE", "osint.collected"))
    in_queue: str = field(default_factory=lambda: _env("PIPELINE_IN_QUEUE", "pipeline.in"))
    in_routing_key: str = field(default_factory=lambda: _env("PIPELINE_IN_ROUTING_KEY", "collected.#"))

    # Output: what the OpenCTI connector consumes.
    out_exchange: str = field(default_factory=lambda: _env("PIPELINE_OUT_EXCHANGE", "osint.processed"))
    out_routing_key: str = field(default_factory=lambda: _env("PIPELINE_OUT_ROUTING_KEY", "processed.event"))

    # Dead letters: events we could not process.
    dlq_exchange: str = field(default_factory=lambda: _env("PIPELINE_DLQ_EXCHANGE", "osint.dead"))
    dlq_queue: str = field(default_factory=lambda: _env("PIPELINE_DLQ_QUEUE", "pipeline.dead"))
    dlq_routing_key: str = field(default_factory=lambda: _env("PIPELINE_DLQ_ROUTING_KEY", "dead.event"))

    prefetch: int = field(default_factory=lambda: _env_int("PIPELINE_PREFETCH", 20))
    heartbeat: int = field(default_factory=lambda: _env_int("RABBITMQ_HEARTBEAT", 60))

    @property
    def url(self) -> str:
        from urllib.parse import quote

        return (
            f"amqp://{quote(self.user, safe='')}:{quote(self.password, safe='')}"
            f"@{self.host}:{self.port}/{quote(self.vhost, safe='')}"
        )


@dataclass(frozen=True)
class MongoConfig:
    uri: str = field(default_factory=lambda: _env("MONGO_URI", "mongodb://mongodb:27017"))
    database: str = field(default_factory=lambda: _env("MONGO_DB", "osint"))
    events_collection: str = field(default_factory=lambda: _env("MONGO_EVENTS_COLLECTION", "events"))
    dedup_collection: str = field(default_factory=lambda: _env("MONGO_DEDUP_COLLECTION", "dedup"))
    enabled: bool = field(default_factory=lambda: _env_bool("MONGO_ENABLED", True))


@dataclass(frozen=True)
class MinioConfig:
    endpoint: str = field(default_factory=lambda: _env("MINIO_ENDPOINT", "minio:9000"))
    access_key: str = field(default_factory=lambda: _env("MINIO_ACCESS_KEY", "minioadmin"))
    secret_key: str = field(default_factory=lambda: _env("MINIO_SECRET_KEY", "minioadmin"))
    bucket: str = field(default_factory=lambda: _env("MINIO_BUCKET", "osint-raw"))
    secure: bool = field(default_factory=lambda: _env_bool("MINIO_SECURE", False))
    enabled: bool = field(default_factory=lambda: _env_bool("MINIO_ENABLED", True))


@dataclass(frozen=True)
class PipelineConfig:
    rabbit: RabbitConfig = field(default_factory=RabbitConfig)
    mongo: MongoConfig = field(default_factory=MongoConfig)
    minio: MinioConfig = field(default_factory=MinioConfig)

    log_level: str = field(default_factory=lambda: _env("LOG_LEVEL", "INFO"))
    log_format: str = field(default_factory=lambda: _env("LOG_FORMAT", "json"))  # json | text
    service_name: str = field(default_factory=lambda: _env("SERVICE_NAME", "pipeline"))

    # Lab safety: accept ONLY RFC 5737 IPs and .example/.test suffixes, the
    # same rule the existing pipeline/process.py enforces. See validator.py.
    lab_mode: bool = field(default_factory=lambda: _env_bool("LAB_MODE", False))

    dedup_ttl_days: int = field(default_factory=lambda: _env_int("DEDUP_TTL_DAYS", 30))
    store_raw: bool = field(default_factory=lambda: _env_bool("STORE_RAW", True))
    assets_file: str = field(default_factory=lambda: _env("ASSETS_FILE", "/app/config/assets.json"))

    # A numeric threshold, kept for operators who want one. It can no longer
    # remove an event that concerns a monitored asset or that could not be
    # assessed -- see should_publish() in main.py. That rail is what the 40
    # floor in risk_engine.py used to be, moved to where dropping happens.
    min_risk_to_publish: int = field(default_factory=lambda: _env_int("MIN_RISK_TO_PUBLISH", 0))

    assessment_policy_file: str = field(
        default_factory=lambda: _env("ASSESSMENT_POLICY_FILE", "/app/config/assessment_policies.json")
    )

    asset_errors: list[str] = field(default_factory=list)

    def assets_signature(self) -> tuple:
        """A cheap fingerprint of the asset files, for noticing edits.

        Assets used to be read once at startup, which quietly undid the whole
        point of pulling them automatically: a collector could refresh the
        generated file every hour and the running pipeline would keep scoring
        against the list it loaded on boot, until someone happened to restart
        it. Leaks for a newly monitored asset would arrive and score as a
        stranger's, with nothing anywhere saying why.

        Two stat() calls per minute is a fair price for not having that.
        """
        path = Path(self.assets_file)
        files = [path]
        if path.parent.is_dir():
            files += sorted(
                p for p in path.parent.glob(f"{path.stem}.*{path.suffix}") if p != path
            )
        signature = []
        for candidate in files:
            try:
                stat = candidate.stat()
                signature.append((str(candidate), stat.st_mtime_ns, stat.st_size))
            except OSError:
                signature.append((str(candidate), 0, 0))
        return tuple(signature)

    def load_assets(self) -> dict[str, Any]:
        """Monitored assets used by the risk engine.

        TWO KINDS OF FILE, MERGED
        -------------------------
        `assets.json` is hand-maintained: brands, internal keywords, CVEs of
        products we run -- things only a person knows.

        `assets.<source>.json` beside it is GENERATED by a collector from what
        that source is already watching (see collectors/leakradar/assets.py).
        Never hand-edit those; they are overwritten.

        Why the split: a value someone starts monitoring at LeakRadar is, by
        definition, an asset they care about. Requiring them to ALSO type it
        into assets.json is how the two lists drift -- and the drift is silent,
        because a leak for an unlisted asset still arrives, matches nothing,
        scores low, and gets buried. Pulling instead of pushing means adding a
        monitor in one place is enough.

        Missing files are not an error: no assets simply means nothing scores
        as ours.
        """
        merged: dict[str, Any] = {}
        # Cleared in place each load (the config is frozen): this reports the
        # CURRENT state of the files, not a growing history.
        self.asset_errors.clear()
        path = Path(self.assets_file)

        candidates = [path]
        if path.parent.is_dir():
            # assets.leakradar.json, assets.misp.json, ...
            candidates += sorted(
                p for p in path.parent.glob(f"{path.stem}.*{path.suffix}") if p != path
            )

        for candidate in candidates:
            if not candidate.is_file():
                continue
            try:
                # utf-8-sig, not utf-8: PowerShell's `Set-Content -Encoding UTF8`
                # and several Windows editors write a byte-order mark. Plain
                # utf-8 chokes on it, and the file below used to be skipped in
                # silence -- so one save from Notepad could empty the entire
                # asset list, and every leak would score as a stranger's with
                # nothing anywhere to say why. utf-8-sig reads both forms.
                with candidate.open("r", encoding="utf-8-sig") as handle:
                    data = json.load(handle)
            except (OSError, json.JSONDecodeError) as exc:
                # LOUD. A malformed asset file means assets silently stop
                # matching, which is indistinguishable from "no leaks today".
                self.asset_errors.append(f"{candidate.name}: {exc}")
                logger.error(
                    "asset file could not be read - its assets will NOT match anything",
                    extra={"file": str(candidate), "error": str(exc)},
                )
                continue
            if not isinstance(data, dict):
                self.asset_errors.append(f"{candidate.name}: not a JSON object")
                logger.error(
                    "asset file is not a JSON object - ignored",
                    extra={"file": str(candidate)},
                )
                continue
            for key, values in data.items():
                if key.startswith("_") or not isinstance(values, list):
                    continue
                bucket = merged.setdefault(key, [])
                for value in values:
                    if value not in bucket:
                        bucket.append(value)
        return merged


def load_config() -> PipelineConfig:
    return PipelineConfig()
