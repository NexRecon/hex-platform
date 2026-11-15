"""LeakRadar collector -- stage one, the free half.

    /notification_runs  ->  locked leak records  ->  RabbitMQ osint.collected

Every leak reaches OpenCTI through this path WITHOUT a point being spent. A
locked record already carries everything except the password: the url the
credential opens, the account name, the date, and the category. That is enough
to normalize it, score it against config/assets.json, and put it in front of a
human ranked by how much it matters.

Stage two -- spending a point to reveal the credential -- happens only after a
human labels the event in OpenCTI, and lives in approval_watcher.py.

The split is the whole design. Anything that polls is free by construction,
because the only method that can spend is not reachable from here.
"""

from __future__ import annotations

import json
import os
import time
from pathlib import Path
from typing import Any

from .assets import monitor_value
from .client import LeakRadarClient, LeakRadarError, summarize

# Where we remember which runs we have already forwarded. A file, not memory:
# a restart must not re-publish the same leaks (dedup would catch them, but
# spending the pipeline's time on known-duplicate work is still wrong).
DEFAULT_STATE_FILE = "/var/lib/leakradar/seen_runs.json"


class SeenRuns:
    """Run ids already forwarded. Bounded so the file cannot grow forever."""

    def __init__(self, path: str, keep: int = 5000) -> None:
        self.path = Path(path)
        self.keep = keep
        self._order: list[str] = []
        self._set: set[str] = set()
        self._load()

    def _load(self) -> None:
        try:
            data = json.loads(self.path.read_text("utf-8"))
            self._order = [str(x) for x in data.get("runs", [])]
            self._set = set(self._order)
        except (OSError, json.JSONDecodeError, AttributeError):
            self._order, self._set = [], set()

    def __contains__(self, run_id: str) -> bool:
        return run_id in self._set

    def add(self, run_id: str) -> None:
        if run_id in self._set:
            return
        self._order.append(run_id)
        self._set.add(run_id)
        if len(self._order) > self.keep:
            dropped = self._order[: -self.keep]
            self._order = self._order[-self.keep :]
            self._set.difference_update(dropped)

    def save(self) -> None:
        try:
            self.path.parent.mkdir(parents=True, exist_ok=True)
            # Write-then-rename: a crash mid-write must not leave a truncated
            # file that reads as "nothing seen" and republishes everything.
            tmp = self.path.with_suffix(".tmp")
            tmp.write_text(json.dumps({"runs": self._order}), "utf-8")
            tmp.replace(self.path)
        except OSError as exc:
            # Losing state costs a duplicate pass, not data -- never fatal.
            print(f"WARN could not persist seen-runs state: {exc}", flush=True)


class LeakRadarCollector:
    def __init__(
        self,
        client: LeakRadarClient,
        publish: Any,
        state: SeenRuns,
        logger: Any = None,
    ) -> None:
        self.client = client
        self.publish = publish        # callable(dict) -> bool
        self.state = state
        self.log = logger or _print_logger
        self._points_logged_on = ""
        self._assets_refreshed = 0.0
        # notification_id -> the value that notification watches. See
        # refresh_monitor_index() for why this map is not optional.
        self._monitors: dict[str, str] = {}
        self._monitors_at = 0.0
        self.stats = {"runs_seen": 0, "runs_new": 0, "leaks": 0, "published": 0,
                      "failed": 0, "unresolved_runs": 0}

    # --- which of OUR assets did this run fire for? -------------------------

    def refresh_monitor_index(self, *, force: bool = False,
                              every_seconds: int = 900) -> int:
        """Rebuild notification_id -> monitored value. Free, read-only.

        WHY THIS EXISTS
        ---------------
        A `raw_files` run says three of our strings were found in a leaked
        archive, but the run itself reports `notification_value: null` and its
        items carry no indicator either -- only a container id, a path inside
        the archive and a line number. The single field that links the finding
        to something of ours is `notification_id`, and resolving it needs the
        monitor list.

        Without this map a real finding about our own host arrives with no
        indicator, matches no asset, scores as a stranger's problem and is
        dropped as unpublishable -- while every log line stays green. That is
        the failure mode this platform keeps being bitten by, so the map is
        built from the free `/notifications` call and the failure to build it is
        an error, never a shrug.
        """
        now = time.time()
        if not force and now - self._monitors_at < every_seconds:
            return len(self._monitors)
        try:
            notifications = self.client.notifications()
        except LeakRadarError as exc:
            # Keep the previous map: stale is far better than empty, because
            # empty means every raw-file finding loses its indicator.
            self.log("error", "could not refresh the monitor index; keeping the previous one",
                     error=str(exc), known=len(self._monitors))
            self._monitors_at = now
            return len(self._monitors)

        index: dict[str, str] = {}
        blank = 0
        for item in notifications:
            identifier = str(item.get("id") or "").strip()
            if not identifier:
                continue
            value = monitor_value(item)
            if value:
                index[identifier] = value
            else:
                blank += 1
        self._monitors = index
        self._monitors_at = now
        self.log("info", "monitor index refreshed", monitors=len(index),
                 without_readable_target=blank)
        return len(index)

    def resolve_monitored_value(self, run: dict) -> str:
        """The asset a run fired for, from the run itself or via its monitor.

        Tries the direct field first -- some datasets do populate it -- and only
        then pays for the lookup. A miss triggers exactly one forced refresh,
        because the usual cause is a monitor added since the last refresh.
        """
        direct = str(run.get("notification_value") or "").strip()
        if direct:
            return direct
        identifier = str(run.get("notification_id") or "").strip()
        if not identifier:
            return ""
        value = self._monitors.get(identifier)
        if value:
            return value
        self.refresh_monitor_index(force=True)
        return self._monitors.get(identifier, "")

    def poll_once(self) -> int:
        """One free pass. Returns how many leak records were published.

        Every outcome is logged, including "nothing to do". A collector that
        polls successfully and finds no new runs is indistinguishable, in the
        logs, from one that is silently broken -- and this platform has been
        bitten by that shape of failure enough times to pay one log line a
        poll to never be bitten by it again.
        """
        runs = self.client.notification_runs()
        self.stats["runs_seen"] += len(runs)
        published = 0
        skipped = 0

        if not runs:
            self.log("info", "poll: the account reports no notification runs",
                     hint="monitors can have fired without producing runs the API returns; "
                          "check with: python tools/check_access.py --runs")
            return 0

        for run in runs:
            run_id = str(run.get("id") or run.get("run_id") or "")
            if not run_id:
                self.log("warn", "a notification run has no id; skipped",
                         keys=sorted(run.keys()))
                continue
            if run_id in self.state:
                skipped += 1
                continue
            self.stats["runs_new"] += 1

            # A raw-file run's items carry no indicator of their own, so without
            # the monitored value the finding cannot be attributed to anything.
            # Publishing it anyway would send a real hit about our own estate to
            # the dead-letter queue, so the run is left UNSEEN and retried
            # instead: the usual cause is a monitor the index has not picked up
            # yet, and that fixes itself on the next pass.
            dataset = str(run.get("dataset") or "")
            monitored = self.resolve_monitored_value(run)
            if not monitored and dataset == "raw_files":
                self.stats["unresolved_runs"] += 1
                self.log("error",
                         "run withheld: its monitored asset could not be resolved",
                         run_id=run_id, dataset=dataset,
                         notification_id=run.get("notification_id"),
                         monitors_known=len(self._monitors),
                         hint="a raw_files item has no indicator of its own; check the "
                              "monitor still exists: python tools/check_access.py --runs")
                continue

            try:
                items = self.client.run_items(run_id)
            except LeakRadarError as exc:
                # Do NOT mark the run seen: it must be retried next pass.
                self.log("error", "could not fetch run items", run_id=run_id, error=str(exc))
                self.stats["failed"] += 1
                continue

            self.stats["leaks"] += len(items)
            sent = 0
            for item in items:
                message = self._to_message(item, run, monitored)
                if self.publish(message):
                    sent += 1
                else:
                    self.stats["failed"] += 1

            published += sent
            self.stats["published"] += sent

            # Only remember the run once everything in it was handed over.
            if sent == len(items):
                self.state.add(run_id)
            else:
                self.log("warn", "run partially published, will retry",
                         run_id=run_id, sent=sent, total=len(items))

        self.state.save()
        withheld = self.stats["unresolved_runs"]
        if published == 0:
            self.log("info", "poll: nothing new",
                     runs=len(runs), already_seen=skipped, withheld=withheld,
                     hint=("every run was handled on an earlier pass; delete the "
                           "leakradar-state volume to re-ingest from scratch")
                          if skipped == len(runs) else "")
        else:
            self.log("info", "poll: published locked leaks",
                     published=published, runs=len(runs), already_seen=skipped,
                     withheld=withheld)
        return published

    def _to_message(self, item: dict, run: dict, monitored: str = "") -> dict[str, Any]:
        """Shape a raw LeakRadar record into a pipeline message.

        The record is passed through as-is apart from the context fields below
        -- the normalizer is what interprets it, and duplicating that logic here
        is how the two drift apart. The one thing added rather than copied is
        `notification_value`: it is not in the item and not in the run, it comes
        from a second endpoint, and only the collector can see both.
        """
        message = dict(item)
        message["source"] = "leakradar"
        message.setdefault("dataset", run.get("dataset") or "stealer_logs")
        message["notification_run_id"] = str(run.get("id") or run.get("run_id") or "")
        if run.get("notification_id") is not None:
            message["notification_id"] = run["notification_id"]
        resolved = monitored or str(run.get("notification_value") or "")
        if resolved:
            message["notification_value"] = resolved
        return message

    def observe_points(self) -> None:
        """Log the remaining balance once per calendar day.

        Reading the profile is free, and the daily series answers a question
        nobody should be guessing at: do points RENEW each day (so an unused
        day is wasted allowance) or ACCUMULATE (so nothing is lost by waiting)?
        That answer decides whether automatic unlocking is worth having at all,
        and after a week of these lines it is a fact rather than an impression.
        """
        today = time.strftime("%Y-%m-%d", time.gmtime())
        if self._points_logged_on == today:
            return
        try:
            remaining = self.client.points_remaining()
        except Exception as exc:  # noqa: BLE001
            self.log("warn", "could not read the points balance", error=str(exc))
            self._points_logged_on = today
            return
        self._points_logged_on = today
        if remaining is None:
            self.log("info", "points balance: the account does not expose one",
                     date=today, note="renew-vs-accumulate cannot be measured automatically")
        else:
            self.log("info", "points balance", date=today, remaining=remaining)

    def refresh_assets(self, out_path: str, every_seconds: int = 3600) -> bool:
        """Keep the generated asset file in step with the monitored list.

        Without this, adding a monitor at LeakRadar means also running a
        command on the platform -- and the day that step is forgotten, leaks
        for the new asset arrive, match nothing, score as a stranger's problem
        and get buried. Nothing errors; the asset is simply unprotected.

        Reading the monitor list is free, so this is only rate-limited to keep
        the logs quiet, not to save anything.
        """
        if not out_path:
            return False
        now = time.time()
        if now - self._assets_refreshed < every_seconds:
            return False
        self._assets_refreshed = now
        try:
            from .assets import LeakRadarAssets

            LeakRadarAssets(self.client, logger=self.log).pull(out_path)
            return True
        except Exception as exc:  # noqa: BLE001
            # Never fatal: stale assets are worse than fresh ones, but far
            # better than a collector that stops ingesting because of them.
            self.log("warn", "could not refresh monitored assets", error=str(exc))
            return False

    def run_forever(self, interval_seconds: int = 300, assets_path: str = "") -> None:
        self.log("info", "leakradar collector started",
                 interval=interval_seconds, dry_run=self.client.dry_run,
                 assets_path=assets_path or "(not syncing assets)")
        while True:
            try:
                self.observe_points()
                self.refresh_assets(assets_path)
                # Warm before the first poll: a raw-file run found with an empty
                # index would be withheld for a cycle for no reason.
                self.refresh_monitor_index()
                count = self.poll_once()
                if count:
                    self.log("info", "published locked leaks", count=count, **self.stats)
            except LeakRadarError as exc:
                self.log("error", "poll failed", error=str(exc))
            except Exception as exc:  # noqa: BLE001
                self.log("error", "unexpected collector error", error=str(exc))
            time.sleep(interval_seconds)


def _print_logger(level: str, message: str, **fields: Any) -> None:
    extra = " ".join(f"{k}={v}" for k, v in fields.items())
    print(f"[{level.upper()}] {message} {extra}".rstrip(), flush=True)


def main() -> int:
    # Imported here so the module stays importable without pika for the tests.
    import pika

    token = os.getenv("LEAKRADAR_TOKEN", "")
    if not token:
        print("ERROR LEAKRADAR_TOKEN is not set", flush=True)
        return 2

    dry_run = os.getenv("LEAKRADAR_DRY_RUN", "true").lower() not in ("false", "0", "no")
    client = LeakRadarClient(
        token=token,
        base_url=os.getenv("LEAKRADAR_BASE_URL", "https://api.leakradar.io"),
        dry_run=dry_run,
    )

    params = pika.ConnectionParameters(
        host=os.getenv("RABBITMQ_HOST", "rabbitmq"),
        port=int(os.getenv("RABBITMQ_PORT", "5672")),
        credentials=pika.PlainCredentials(
            os.getenv("RABBITMQ_USER", "guest"),
            os.getenv("RABBITMQ_PASS", "guest"),
        ),
        heartbeat=600,
        blocked_connection_timeout=300,
    )
    connection = pika.BlockingConnection(params)
    channel = connection.channel()
    exchange = os.getenv("RABBITMQ_OUT_EXCHANGE", "osint.collected")
    channel.exchange_declare(exchange=exchange, exchange_type="topic", durable=True)

    def publish(message: dict) -> bool:
        try:
            channel.basic_publish(
                exchange=exchange,
                # The pipeline binds osint.collected with collected.#.
                # Keep every collector message under that namespace so
                # RabbitMQ routes it instead of silently discarding it.
                routing_key="collected.leak",
                body=json.dumps(message, default=str),
                properties=pika.BasicProperties(delivery_mode=2, content_type="application/json"),
            )
            return True
        except Exception as exc:  # noqa: BLE001
            print(f"[ERROR] publish failed {exc}", flush=True)
            return False

    collector = LeakRadarCollector(
        client=client,
        publish=publish,
        state=SeenRuns(os.getenv("LEAKRADAR_STATE_FILE", DEFAULT_STATE_FILE)),
    )
    try:
        collector.run_forever(
            int(os.getenv("LEAKRADAR_INTERVAL", "300")),
            # Written where the pipeline reads it; the pipeline notices the
            # change on its own, so adding a monitor needs no other action.
            assets_path=os.getenv("LEAKRADAR_ASSETS_FILE", "/app/config/assets.leakradar.json"),
        )
    finally:
        connection.close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
