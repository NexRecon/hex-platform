"""The daily report: what each stage of the platform did in the last 24 hours.

Every number comes from the stores (MongoDB, MinIO, Elasticsearch), so the report
shows what happened, not what was configured. Problems come first: a source that
stopped or failed, refused data, MISP not receiving. Sent once a day by the
alerter through the same channels as alerts, at ALERT_DAILY_REPORT_HOUR (UTC); a
pass that finds the day's report unsent and the hour gone sends it late.
"""
import logging
from datetime import datetime, timedelta

from bson import ObjectId

log = logging.getLogger("alerting.report")

STATE_FIELD = "last_report_day"
# the publisher passes every 5 minutes; three missed passes count as down
MISP_TOLERANCE = timedelta(minutes=15)
SOURCE_NAMES = {"telegram": "تيليجرام", "rss": "مدونات الأمن (RSS)", "ahmia": "Ahmia",
                "torbot": "TorBot", "paste": "مواقع التسريبات", "mock": "البيانات الوهمية"}
RULE_NAMES = {"telegram-ioc": "مؤشر من تيليجرام", "watchlist": "قائمة المراقبة",
              "critical-ioc": "مؤشر حرج", "known-indicator": "مؤشر معروف",
              "collector-failure": "فشل جمع", "dead-letter": "بيانات مرفوضة"}
CONTENT_TYPES = {"telegram": "رسالة", "rss": "مقال"}


def _count_objects(minio, bucket, prefix, since, now):
    """Objects under prefix/YYYY/MM/DD/ written in [since, now)."""
    total, day = 0, since.date()
    while day <= now.date():
        for obj in minio.list_objects(bucket, prefix=f"{prefix}{day:%Y/%m/%d}/", recursive=True):
            if since <= obj.last_modified < now:
                total += 1
        day += timedelta(days=1)
    return total


def downtime(ok_times, prev_ok, since, now, tolerance=MISP_TOLERANCE, first_record=None):
    """How long nothing reached MISP in [since, now), from the times of successful passes.

    Returns {"known", "seconds", "longest": (start, end) or None, "from"}. With no
    record before the window, counting starts at the first record in it, since
    earlier silence may only mean the record did not exist yet.
    """
    if prev_ok is not None:
        start = since
    elif first_record is not None and first_record < now:
        start = max(since, first_record)
    else:
        return {"known": False, "seconds": 0, "longest": None, "from": None}
    points = [start] + sorted(t for t in ok_times if start <= t < now) + [now]
    down, longest = 0, None
    for a, b in zip(points, points[1:]):
        if b - a > tolerance:
            down += (b - a).total_seconds()
            if longest is None or b - a > longest[1] - longest[0]:
                longest = (a, b)
    return {"known": True, "seconds": int(down), "longest": longest, "from": start}


def _duration(seconds):
    hours, minutes = int(seconds // 3600), int(seconds % 3600 // 60)
    if hours and minutes:
        return f"{hours} ساعة و{minutes} دقيقة"
    return f"{hours} ساعة" if hours else f"{minutes} دقيقة"


def gather(db, minio, es, *, bucket, alerts_index, now, hours=24):
    """The facts of the last `hours`, as plain data."""
    since = now - timedelta(hours=hours)
    window = {"$gte": ObjectId.from_datetime(since), "$lt": ObjectId.from_datetime(now)}
    week = {"$gte": ObjectId.from_datetime(now - timedelta(days=7))}

    sources = {}
    for name in sorted(db.collector_runs.distinct("collector", {"_id": week})):
        runs = list(db.collector_runs.find({"collector": name, "_id": window}).sort("_id", 1))
        failed = [r for r in runs if r.get("status") != "ok"]
        reason = ""
        if failed:
            r = failed[-1]
            reason = str(r.get("error") or (r.get("source_errors") or [{}])[0].get("error", ""))
        sources[name] = {
            "runs": len(runs), "failed": len(failed), "reason": reason[:120],
            "new_items": db.ingest_events.count_documents(
                {"collector": name, "data_type": {"$ne": "IOC"}, "_id": window}),
            "last_run": runs[-1]["_id"].generation_time if runs else None,
        }

    iocs = list(db.ingest_events.find({"data_type": "IOC", "_id": window},
                                      {"raw_data.value": 1, "collector": 1}).sort("_id", -1))
    alerts = {}
    resp = es._call("POST", f"/{alerts_index}/_search", json={
        "size": 0, "query": {"range": {"created_at": {"gte": since.isoformat(), "lt": now.isoformat()}}},
        "aggs": {"rule": {"terms": {"field": "rule", "size": 20}}}})
    if resp.status_code == 200:
        alerts = {b["key"]: b["doc_count"] for b in resp.json()["aggregations"]["rule"]["buckets"]}

    publisher = db.publisher_state.find_one({"_id": "misp"}) or {}
    last_run = (publisher.get("last_run") or {}).get("at")
    ok_times = [r["at"].replace(tzinfo=r["at"].tzinfo or now.tzinfo) for r in
                db.publisher_runs.find({"ok": True, "at": {"$gte": since, "$lt": now}}, {"at": 1})]
    prev = db.publisher_runs.find_one({"ok": True, "at": {"$lt": since}}, sort=[("at", -1)])
    first = db.publisher_runs.find_one({}, sort=[("at", 1)])

    def aware(doc):
        return doc["at"].replace(tzinfo=doc["at"].tzinfo or now.tzinfo) if doc else None
    return {
        "since": since, "now": now, "sources": sources,
        "iocs": [(d.get("raw_data", {}).get("value"), d.get("collector")) for d in iocs],
        "filtered": _count_objects(minio, bucket, "filtered/", since, now),
        "refused": _count_objects(minio, bucket, "dead-letter/nifi/", since, now),
        "alerts": alerts, "alerts_known": resp.status_code == 200,
        "misp_last_run": last_run, "misp_error": publisher.get("last_error"),
        "misp_down": downtime(ok_times, aware(prev), since, now, first_record=aware(first)),
    }


def problems(facts):
    """What needs attention, most important first."""
    found = []
    for name, s in facts["sources"].items():
        label = SOURCE_NAMES.get(name, name)
        if s["runs"] == 0:
            found.append(f"{label}: لم يعمل خلال هذه الفترة (الجهاز مطفأ أو الجامع متوقف)")
        elif s["failed"] == s["runs"]:
            found.append(f"{label}: فشلت كل دوراته ({s['runs']}). السبب: {s['reason']}")
        elif s["failed"]:
            found.append(f"{label}: فشلت {s['failed']} من {s['runs']} دورة. آخر سبب: {s['reason']}")
    last = facts["misp_last_run"]
    if not last:
        found.append("MISP و OpenCTI: لم يصلهما شيء بعد")
    else:
        age = facts["now"] - datetime.fromisoformat(last)
        if age > timedelta(hours=1):
            found.append(f"MISP و OpenCTI: آخر إرسال قبل {int(age.total_seconds() // 3600)} ساعة، "
                         "غالباً متوقفان (لا يعملان تلقائياً بعد إعادة تشغيل الجهاز)")
    down = facts.get("misp_down") or {}
    if down.get("known") and down["seconds"] > MISP_TOLERANCE.total_seconds():
        found.append(f"MISP و OpenCTI: لم يستقبلا شيئاً لمدة {_duration(down['seconds'])} خلال هذه الفترة")
    if facts["misp_error"] not in (None, "None", ""):
        found.append(f"MISP: {str(facts['misp_error'])[:120]}")
    if facts["refused"]:
        found.append(f"رُفض {facts['refused']} مؤشر أثناء المعالجة (راجع لوحة التنبيهات)")
    return found


def render(facts, *, utc_offset_hours=3, late=False):
    """The report as Arabic text."""
    def local(dt):
        return (dt + timedelta(hours=utc_offset_hours)).strftime("%m-%d %H:%M")

    lines = ["التقرير اليومي - منصة OSINT",
             f"من {local(facts['since'])} إلى {local(facts['now'])} (بتوقيتك)"]
    if late:
        lines.append("(متأخر عن موعده: الجهاز كان مطفأً وقت الإرسال)")
    issues = problems(facts)
    lines += ["", "الحالة: سليمة، كل المراحل عملت" if not issues else "الحالة: تحتاج انتباهاً"]
    lines += [f"- {p}" for p in issues]

    lines += ["", "الجمع:"]
    for name, s in facts["sources"].items():
        ok = s["runs"] - s["failed"]
        kind = CONTENT_TYPES.get(name, "عنصر")
        lines.append(f"- {SOURCE_NAMES.get(name, name)}: {s['runs']} دورة ({ok} ناجحة)، "
                     f"{s['new_items']} {kind} جديد")

    iocs = facts["iocs"]
    lines += ["", "المؤشرات:",
              f"- حُفظ {len(iocs)} مؤشر جديد",
              f"- استُبعد {facts['filtered']} كقيم بريئة",
              f"- رُفض {facts['refused']}"]
    for value, collector in iocs[:5]:
        lines.append(f"   {value}  ({SOURCE_NAMES.get(collector, collector)})")
    if len(iocs) > 5:
        lines.append(f"   و{len(iocs) - 5} غيرها في لوحة Kibana")

    total = sum(facts["alerts"].values())
    lines += ["", f"التنبيهات: {total}" if facts["alerts_known"] else "التنبيهات: تعذّرت قراءتها"]
    for rule, n in sorted(facts["alerts"].items(), key=lambda kv: -kv[1]):
        lines.append(f"- {RULE_NAMES.get(rule, rule)}: {n}")

    last = facts["misp_last_run"]
    lines += ["", "التحليل (MISP ثم OpenCTI):",
              f"- آخر إرسال: {local(datetime.fromisoformat(last))}" if last
              else "- لم يُرسل شيء بعد"]
    down = facts.get("misp_down") or {}
    if not down.get("known"):
        lines.append("- مدة التوقف: غير معروفة بعد (التسجيل بدأ للتو)")
    elif down["seconds"] <= MISP_TOLERANCE.total_seconds():
        lines.append("- لم يتوقف خلال هذه الفترة")
    else:
        a, b = down["longest"]
        lines.append(f"- مدة التوقف: {_duration(down['seconds'])}، أطولها من {local(a)} إلى {local(b)}")
    if down.get("known") and down["from"] > facts["since"]:
        lines.append(f"  (محسوبة منذ بدء التسجيل {local(down['from'])})")
    return "\n".join(lines)


def due(state_doc, now, hour):
    """(send now?, late?) for the daily report."""
    today = now.strftime("%Y-%m-%d")
    if now.hour < hour or (state_doc or {}).get(STATE_FIELD) == today:
        return False, False
    return True, now.hour > hour


def send(notifiers, text):
    """Deliver to every channel; returns {channel: error} for those that failed."""
    errors = {}
    for n in notifiers:
        try:
            n.send_report(text)
        except Exception as e:                      # noqa: BLE001 - one channel must not stop the rest
            errors[n.channel] = str(e)
            log.warning("daily report not sent to %s: %s", n.channel, e)
    return errors
