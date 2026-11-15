"""Tell someone when a finding actually needs them. Nothing else.

WHY THIS IS THE LAST PIECE
--------------------------
A platform you have to remember to open is a slower version of the website it
collects from. The difference is that it calls you.

But a notification for every finding is a notification for none: 166 events in
this platform, and on any ordinary day most of them concern nobody. The reason
this module could not be written until now is that there was nothing to filter
on -- `risk.score` blended three questions into one number, so "notify above
70" meant "notify about things that are severe, OR ours, OR confident, in some
proportion nobody could state".

`assessment.handling_priority` is a decision, not a score. `urgent` means a
confirmed exposure of a monitored asset with real severity behind it. That is
a thing worth a phone buzzing at 2am. `track` is not.

WHAT IT WILL NOT SEND
---------------------
* Never a password, a token, or evidence content. The message carries the
  title, the four judgements, the asset, and a link - nothing that would make
  the notification itself a leak. Notifications cross networks and sit in
  other people's message history.
* Never the same event twice. Dedupe is by event id in Mongo, so a restart,
  a re-assessment or a replay cannot produce a second buzz for one finding.
* Never a flood. Above the hourly cap it sends ONE summary line and stops,
  because fifty alerts in a minute is how people turn alerts off.

FAILING IS NOT ESCALATING
-------------------------
Every send is wrapped: a channel being down, slow, or misconfigured must never
stall or fail the pipeline. A missed notification is a missed notification;
a stalled pipeline is a platform that stops collecting. The failure is logged
and the event is still saved, assessed and published as usual.
"""

from __future__ import annotations

import json
import os
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime, timedelta, timezone
from typing import Any

from .logger import get_logger

logger = get_logger(__name__)

# Priorities worth interrupting someone for. Deliberately short.
DEFAULT_ON = ("urgent",)

# Keys that must never reach a message, whatever a future caller passes in.
# This is belt-and-braces: build_message() only reads named fields anyway.
FORBIDDEN = ("password", "passwd", "secret", "token", "cookie", "_text",
             "content", "evidence", "payload", "authorization")

PRIORITY_AR = {
    "urgent": "عاجلة", "high": "مرتفعة", "normal": "عادية",
    "track": "متابعة", "needs_verification": "تحتاج تحققًا",
}
SEVERITY_AR = {
    "critical": "حرجة", "high": "مرتفعة", "medium": "متوسطة",
    "low": "منخفضة", "none": "لا شيء", "unknown": "غير محددة",
}
APPLICABILITY_AR = {
    "confirmed": "مؤكد", "probable": "محتمل", "mentioned": "ذكر اسم فقط",
    "none": "لا يخصّنا", "unknown": "تعذّر التقييم",
}


def _env(key: str, default: str = "") -> str:
    return (os.environ.get(key) or default).strip()


def scrub(text: str) -> str:
    """Last line of defence before anything leaves the network.

    build_message() never reads a secret field, so this should be a no-op. It
    exists because 'should be' is not a guarantee, and a notification is the
    one output that leaves the machine by design.
    """
    lowered = text.lower()
    for word in FORBIDDEN:
        if word in lowered:
            logger.error("notification blocked: it contained %r", word)
            return ""
    return text


def build_message(event: dict[str, Any], base_url: str = "") -> str:
    """One finding, as a short Arabic message. No secrets, by construction."""
    a = event.get("assessment") or {}
    risk = event.get("risk") or {}
    assets = ", ".join(str(x) for x in (risk.get("matched_assets") or [])[:3])
    priority = a.get("handling_priority", "needs_verification")

    lines = [
        f"🔴 اكتشاف {PRIORITY_AR.get(priority, priority)}",
        "",
        str(event.get("title", ""))[:160],
        "",
        f"الأصل: {assets or 'غير محدد'}",
        f"الخطورة الفنية: {SEVERITY_AR.get(a.get('technical_severity'), 'غير محددة')}",
        f"الانطباق: {APPLICABILITY_AR.get(a.get('asset_applicability'), 'غير محدد')}",
        f"المصدر: {event.get('source', '')}",
        f"وقت الرصد: {event.get('observed_at', 'غير متوفر')}",
    ]
    if base_url:
        lines += ["", f"{base_url.rstrip('/')}/?event={urllib.parse.quote(str(event.get('id', '')))}"]
    lines += ["", "محتوى التسريب لا يُرسل في الإشعار. افتح المنصة لمراجعته."]
    return scrub("\n".join(lines))


# --- channels ---------------------------------------------------------------
# Each returns True on success. None of them raise: see the module docstring.

def _post(url: str, payload: dict, timeout: int = 8) -> bool:
    request = urllib.request.Request(
        url, data=json.dumps(payload).encode("utf-8"),
        headers={"Content-Type": "application/json"}, method="POST")
    try:
        with urllib.request.urlopen(request, timeout=timeout) as response:
            return 200 <= response.status < 300
    except (urllib.error.URLError, urllib.error.HTTPError, OSError, TimeoutError) as exc:
        # The URL is not logged: a Slack or Telegram webhook URL is a secret.
        logger.warning("notification channel failed", extra={"error": type(exc).__name__})
        return False


def send_telegram(text: str) -> bool:
    token, chat = _env("TELEGRAM_BOT_TOKEN"), _env("TELEGRAM_CHAT_ID")
    if not token or not chat:
        return False
    return _post(f"https://api.telegram.org/bot{token}/sendMessage",
                 {"chat_id": chat, "text": text, "disable_web_page_preview": True})


def send_slack(text: str) -> bool:
    url = _env("SLACK_WEBHOOK_URL")
    return _post(url, {"text": text}) if url else False


def send_webhook(text: str) -> bool:
    url = _env("ALERT_WEBHOOK_URL")
    return _post(url, {"text": text, "source": "osint-threat-platform"}) if url else False


CHANNELS = (("telegram", send_telegram), ("slack", send_slack), ("webhook", send_webhook))


def configured_channels() -> list[str]:
    names = []
    if _env("TELEGRAM_BOT_TOKEN") and _env("TELEGRAM_CHAT_ID"):
        names.append("telegram")
    if _env("SLACK_WEBHOOK_URL"):
        names.append("slack")
    if _env("ALERT_WEBHOOK_URL"):
        names.append("webhook")
    return names


# --- the notifier -----------------------------------------------------------

class Notifier:
    """Decides, dedupes, rate-limits, sends. Never raises at the caller."""

    def __init__(self, db=None, on: tuple[str, ...] | None = None,
                 hourly_cap: int | None = None, base_url: str = "", dry_run: bool = False):
        self.db = db
        raw = _env("NOTIFY_ON")
        self.on = tuple(x.strip() for x in raw.split(",") if x.strip()) if raw else (on or DEFAULT_ON)
        self.hourly_cap = hourly_cap if hourly_cap is not None else int(_env("NOTIFY_HOURLY_CAP", "12") or 12)
        self.base_url = base_url or _env("NOTIFY_BASE_URL", "http://127.0.0.1:8090")
        self.dry_run = dry_run or _env("NOTIFY_DRY_RUN", "false").lower() == "true"

    # -- gates
    def wants(self, event: dict) -> bool:
        return ((event.get("assessment") or {}).get("handling_priority") or "") in self.on

    def already_sent(self, event_id: str) -> bool:
        if self.db is None:
            return False
        try:
            return self.db.notifications.count_documents({"_id": event_id}, limit=1) > 0
        except Exception:
            # Unable to check is not permission to send twice.
            return True

    def sent_last_hour(self) -> int:
        if self.db is None:
            return 0
        since = (datetime.now(timezone.utc) - timedelta(hours=1)).isoformat()
        try:
            return self.db.notifications.count_documents({"at": {"$gte": since}})
        except Exception:
            return 0

    # -- send
    def deliver(self, text: str) -> list[str]:
        if not text:
            return []
        if self.dry_run:
            logger.info("notification (dry run), not sent", extra={"chars": len(text)})
            return ["dry-run"]
        delivered = []
        for name, fn in CHANNELS:
            try:
                if fn(text):
                    delivered.append(name)
            except Exception as exc:
                logger.warning("channel raised", extra={"channel": name, "error": type(exc).__name__})
        return delivered

    def record(self, event_id: str, delivered: list[str], priority: str) -> None:
        if self.db is None:
            return
        try:
            self.db.notifications.update_one(
                {"_id": event_id},
                {"$set": {"at": datetime.now(timezone.utc).isoformat(),
                          "channels": delivered, "priority": priority}},
                upsert=True)
        except Exception as exc:
            logger.warning("could not record the notification", extra={"error": type(exc).__name__})

    def notify(self, event: dict) -> bool:
        """Returns True only when something was actually delivered."""
        try:
            if not self.wants(event):
                return False
            event_id = str(event.get("id") or "")
            if not event_id or self.already_sent(event_id):
                return False
            if not configured_channels() and not self.dry_run:
                # Nothing to send to. Say so once per event rather than silently
                # doing nothing, so "why no alerts" has an answer in the log.
                logger.info("no notification channel is configured", extra={"event_id": event_id})
                return False

            count = self.sent_last_hour()
            if count >= self.hourly_cap:
                if count == self.hourly_cap:
                    self.deliver(f"⚠️ بلغت الإشعارات الحد ({self.hourly_cap}/ساعة). "
                                 f"الإشعارات التالية موقوفة مؤقتًا — افتح المنصة للمراجعة.")
                    self.record(f"_cap_{datetime.now(timezone.utc):%Y%m%d%H}", ["cap"], "cap")
                return False

            text = build_message(event, self.base_url)
            delivered = self.deliver(text)
            if delivered:
                self.record(event_id, delivered, (event.get("assessment") or {}).get("handling_priority", ""))
                logger.info("notification sent", extra={"event_id": event_id, "channels": delivered})
                return True
            return False
        except Exception as exc:
            # The whole point: a notification problem is never the pipeline's
            # problem. Log it and let processing carry on.
            logger.warning("notification skipped after an error",
                           extra={"error": type(exc).__name__})
            return False
