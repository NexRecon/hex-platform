"""Small, review-first inbox for public cyber security advisories."""
import hashlib
import html
import os
import re
import time
import threading
import urllib.request
import xml.etree.ElementTree as ET
from datetime import datetime, timezone
from email.utils import parsedate_to_datetime
from urllib.parse import urlsplit
from flask import request


FEEDS = ({
    'id': 'cisa-alerts',
    'name': 'CISA — تنبيهات الأمن السيبراني',
    'url': 'https://www.cisa.gov/cybersecurity-advisories/alerts.xml',
    'hosts': {'www.cisa.gov', 'cisa.gov'},
},)
MAX_BYTES = 2_000_000
MAX_ITEMS = 100
MAX_CONTENT_CHARS = 20000
TRANSLATION_ENGINE = 'Argos Translate 1.11.0, local CPU, en→ar (v4)'
POLL_SECONDS = max(300, int(os.getenv('NEWS_POLL_SECONDS', '900')))
CVE_PATTERN = re.compile(r'\bCVE-\d{4}-\d{4,}\b', re.I)
CVSS_PATTERN = re.compile(r'\bCVSS(?:\s*v[23](?:\.\d)?)?\s*(?:score)?\s*(?:is\s*)?[:=]?\s*(\d{1,2}(?:\.\d+)?)\b', re.I)
SEVERITY_PATTERN = re.compile(r'\b(?:severity\s*(?:is|of|as|:|-)?\s*|rated\s+(?:as\s+)?)(critical|high|medium|low)\b', re.I)
KEV_PATTERN = re.compile(r'known exploited vulnerabilities|\bKEV\b|evidence of active exploitation', re.I)


def _text(node, *names):
    for name in names:
        child = node.find(name)
        if child is not None and child.text:
            return child.text.strip()
    return ''


def _plain(value, limit=5000):
    value = re.sub(r'<[^>]*>', ' ', value or '')
    return re.sub(r'\s+', ' ', html.unescape(value)).strip()[:limit]


def _translate_text(value):
    """Translate locally; return a clear status rather than English as Arabic."""
    value = (value or '').strip()
    if not value:
        return '', 'no_source_text'
    try:
        from news_translation import translate_english_to_arabic
        return translate_english_to_arabic(value), 'translated'
    except Exception as exc:
        return '', 'translation_error:' + type(exc).__name__


def _date(value):
    if not value:
        return None
    try:
        stamp = parsedate_to_datetime(value)
        if stamp.tzinfo is None:
            stamp = stamp.replace(tzinfo=timezone.utc)
        return stamp.astimezone(timezone.utc).isoformat()
    except (TypeError, ValueError, OverflowError):
        return None


def _safe_link(value, hosts):
    try:
        parts = urlsplit(value)
        return (parts.scheme == 'https' and parts.hostname in hosts
                and not parts.username and not parts.password)
    except (TypeError, ValueError):
        return False


def assess_news(item):
    """Give a transparent triage hint, never a made-up severity score."""
    title = item.get('title') or ''
    summary = item.get('content_en') or item.get('summary') or ''
    content = title + '\n' + summary
    cves = sorted({match.upper() for match in CVE_PATTERN.findall(content)})
    scores = sorted({match for match in CVSS_PATTERN.findall(content)})
    explicit_severity = sorted({match.group(1).capitalize()
                                 for match in SEVERITY_PATTERN.finditer(content)})
    is_kev = bool(KEV_PATTERN.search(content))
    categories = item.get('categories') or []
    lower = content.casefold()
    if is_kev:
        kind = 'ثغرات مدرجة في CISA KEV / استغلال مذكور'
    elif cves:
        kind = 'تنبيه ثغرات CVE'
    elif 'ransomware' in lower:
        kind = 'فدية إلكترونية'
    elif any(word in lower for word in ('malware', 'trojan', 'backdoor')):
        kind = 'برمجية خبيثة'
    elif 'phishing' in lower:
        kind = 'تصيّد إلكتروني'
    elif categories:
        kind = ' / '.join(categories[:3])
    else:
        kind = 'تنبيه أو إرشاد أمني'
    if scores:
        severity = 'درجة CVSS المذكورة بالمصدر: ' + ', '.join(scores)
    elif explicit_severity:
        severity = 'تصنيف الخطورة الذي ذكره المصدر: ' + ', '.join(explicit_severity)
    else:
        severity = 'لم يذكر الموجز درجة CVSS أو تصنيف خطورة صريحاً'
    priority = ('أولوية متابعة عالية: المصدر يذكر KEV أو استغلالاً نشطاً'
                if is_kev else 'لا يمكن تحديد أولوية موثوقة من الموجز وحده')
    basis = ('وصف آلي أولي اعتماداً على نص الموجز' if kind else '—')
    if is_kev:
        basis += '؛ حالة KEV/الاستغلال منسوبة إلى المصدر وليست تحققاً مستقلاً'
    return {'news_type': kind, 'severity': severity, 'priority': priority,
            'cves': cves, 'assessment_basis': basis}


def damascus_time(value):
    if not value:
        return 'تاريخ النشر غير متوفر بالموجز'
    try:
        from zoneinfo import ZoneInfo
        stamp = datetime.fromisoformat(value.replace('Z', '+00:00'))
        if stamp.tzinfo is None:
            return 'تاريخ بلا منطقة زمنية: ' + value
        local = stamp.astimezone(ZoneInfo('Asia/Damascus'))
        return local.strftime('%Y-%m-%d %H:%M:%S %Z (UTC%z)')
    except (TypeError, ValueError, OverflowError):
        return 'تعذر تحويل الوقت: ' + str(value)


def _load_feed(feed):
    request = urllib.request.Request(feed['url'], headers={'User-Agent': 'OSINT-Review/1.0'})
    class RestrictedRedirect(urllib.request.HTTPRedirectHandler):
        def redirect_request(self, req, fp, code, msg, headers, newurl):
            if not _safe_link(newurl, feed['hosts']):
                raise ValueError('feed redirect outside publisher domain')
            return super().redirect_request(req, fp, code, msg, headers, newurl)

    opener = urllib.request.build_opener(RestrictedRedirect())
    with opener.open(request, timeout=12) as response:
        final_host = urlsplit(response.geturl()).hostname
        if final_host not in feed['hosts']:
            raise ValueError('feed redirected outside its publisher domain')
        payload = response.read(MAX_BYTES + 1)
    if len(payload) > MAX_BYTES:
        raise ValueError('feed exceeded size limit')
    root = ET.fromstring(payload)
    nodes = root.findall('./channel/item')
    if not nodes:  # Atom
        nodes = root.findall('{http://www.w3.org/2005/Atom}entry')
    rows = []
    for item in nodes[:MAX_ITEMS]:
        title = _text(item, 'title', '{http://www.w3.org/2005/Atom}title')
        link = _text(item, 'link')
        if not link:
            atom_link = item.find('{http://www.w3.org/2005/Atom}link')
            link = atom_link.get('href', '') if atom_link is not None else ''
        if not title or not _safe_link(link, feed['hosts']):
            continue
        guid = _text(item, 'guid', '{http://www.w3.org/2005/Atom}id') or link
        summary = _text(item, 'description', 'summary', '{http://www.w3.org/2005/Atom}summary')
        body = _text(item, '{http://purl.org/rss/1.0/modules/content/}encoded',
                     '{http://www.w3.org/2005/Atom}content') or summary
        summary = summary or body
        published = _text(item, 'pubDate', 'published', 'updated',
                          '{http://www.w3.org/2005/Atom}published',
                          '{http://www.w3.org/2005/Atom}updated')
        categories = [_plain((category.text or '').strip(), 80)
                      for category in item.findall('category') if (category.text or '').strip()]
        categories += [category.get('term', '').strip() for category in
                       item.findall('{http://www.w3.org/2005/Atom}category')
                       if category.get('term', '').strip()]
        rows.append({
            '_id': hashlib.sha256((feed['id'] + '|' + guid).encode()).hexdigest(),
            'source_id': feed['id'], 'source': feed['name'], 'title': _plain(title, 500),
            'link': link, 'summary': _plain(summary),
            'content_en': _plain(body, MAX_CONTENT_CHARS),
            'content_truncated': len(_plain(body, MAX_CONTENT_CHARS + 1)) > MAX_CONTENT_CHARS,
            'published_source': published or None,
            'published_at': _date(published), 'categories': categories[:10],
        })
    return rows


def register_news(app, db, audit):
    db.news_items.create_index('source_id')
    db.news_items.create_index([('status', 1), ('published_at', -1)])
    refresh_lock = threading.Lock()
    translation_lock = threading.Lock()
    translation_wake = threading.Event()
    translation_thread = None
    translation_thread_lock = threading.Lock()

    def translate_pending():
        # One background worker keeps model loading and CPU use bounded.
        while True:
            translation_wake.wait()
            translation_wake.clear()
            if not translation_lock.acquire(blocking=False):
                continue
            try:
                cursor = db.news_items.find({'$or': [
                    {'translation_digest': {'$exists': False}},
                    {'$expr': {'$ne': ['$translation_digest', '$content_digest']}},
                    {'translation_engine': {'$ne': TRANSLATION_ENGINE}},
                ]}).sort('published_at', -1).limit(MAX_ITEMS)
                for row in cursor:
                    content = row.get('content_en') or row.get('summary') or ''
                    digest = hashlib.sha256(content.encode()).hexdigest()
                    if (row.get('translation_digest') == digest
                            and row.get('translation_status') == 'translated'
                            and row.get('translation_engine') == TRANSLATION_ENGINE):
                        continue
                    title_ar, title_state = _translate_text(row.get('title'))
                    body_ar, body_state = _translate_text(content)
                    success = title_state == 'translated' and body_state == 'translated'
                    db.news_items.update_one({'_id': row['_id']}, {'$set': {
                        'title_ar': title_ar, 'content_ar': body_ar,
                        'translation_status': 'translated' if success else (body_state if body_state != 'translated' else title_state),
                        'translation_engine': TRANSLATION_ENGINE,
                        'translation_digest': digest, 'content_digest': digest,
                    }})
            except Exception:
                app.logger.exception('local news translation worker failed')
            finally:
                translation_lock.release()

    def ensure_translation_worker():
        # Gunicorn may fork after the app factory runs, so a thread started
        # there can disappear in the serving process. Start it lazily per worker.
        nonlocal translation_thread
        with translation_thread_lock:
            if translation_thread is None or not translation_thread.is_alive():
                translation_thread = threading.Thread(
                    target=translate_pending, name='local-news-translation', daemon=True)
                translation_thread.start()
        translation_wake.set()

    def refresh_feeds():
        if not refresh_lock.acquire(blocking=False):
            return {'error': 'تحديث الأخبار جارٍ بالفعل'}, 409
        added = updated = 0
        errors = []
        try:
            for feed in FEEDS:
                try:
                    for row in _load_feed(feed):
                        row['fetched_at'] = datetime.now(timezone.utc).isoformat()
                        row['content_digest'] = hashlib.sha256(
                            (row.get('content_en') or row.get('summary') or '').encode()).hexdigest()
                        row['source_digest'] = hashlib.sha256('|'.join(
                            str(row.get(k) or '') for k in ('title', 'link', 'summary', 'content_en', 'published_at')
                        ).encode()).hexdigest()
                        prior = db.news_items.find_one({'_id': row['_id']},
                            {'source_digest': 1, 'status': 1})
                        changed = bool(prior and prior.get('source_digest') != row['source_digest'])
                        fields = {k: v for k, v in row.items() if k != '_id'}
                        updates = {'$set': fields, '$setOnInsert': {
                            'status': 'pending', 'reviewed_at': None, 'review_note': ''}}
                        if changed:
                            updates['$set'].update(status='pending', reviewed_at=None, review_note='')
                            # MongoDB rejects a field present in both $set and
                            # $setOnInsert, even though the latter is ignored for
                            # an existing document.
                            updates['$setOnInsert'] = {}
                        result = db.news_items.update_one({'_id': row['_id']}, updates, upsert=True)
                        added += int(result.upserted_id is not None)
                        updated += int(result.matched_count > 0)
                    ensure_translation_worker()
                except Exception as exc:
                    app.logger.error('news feed refresh failed (%s)', type(exc).__name__)
                    errors.append(feed['name'] + ': تعذر جلب الموجز')
            checked = datetime.now(timezone.utc).isoformat()
            state = {'checked_at': checked, 'added': added, 'updated': updated,
                     'errors': errors, 'source_count': len(FEEDS)}
            db.news_sync_state.update_one({'_id': 'current'}, {'$set': state}, upsert=True)
            audit('news_refresh', 'public-rss', added=added, updated=updated, failed=len(errors))
            if errors and not added and not updated:
                return {'error': 'تعذر جلب الأخبار من المصدر الآن؛ لم تُسجل نتيجة فارغة كنجاح.',
                        'sources': errors, 'state': state}, 503
            return state, 200
        finally:
            refresh_lock.release()

    def poll_forever():
        while True:
            refresh_feeds()
            time.sleep(POLL_SECONDS)

    if os.getenv('NEWS_AUTO_POLL', '').lower() == 'true':
        threading.Thread(target=poll_forever, name='public-news-rss', daemon=True).start()

    @app.post('/api/news/refresh')
    def news_refresh():
        result, status = refresh_feeds()
        return result, status

    @app.get('/api/news')
    def news_list():
        # The application factory can run before Gunicorn forks its worker;
        # wake the local translator again on the first real HTTP request.
        ensure_translation_worker()
        status = request.args.get('status', 'pending')
        if status not in ('all', 'pending', 'accepted', 'rejected'):
            return {'error': 'حالة المراجعة غير صالحة'}, 400
        query = {} if status == 'all' else {'status': status}
        rows = list(db.news_items.find(query).sort('published_at', -1).limit(300))
        for row in rows:
            row['_id'] = str(row['_id'])
            row.update(assess_news(row))
            row.pop('translation_digest', None)
        pending_translation = db.news_items.count_documents({'$or': [
            {'translation_digest': {'$exists': False}},
            {'$expr': {'$ne': ['$translation_digest', '$content_digest']}},
        ]})
        return {'items': rows, 'count': len(rows), 'translation_pending': pending_translation,
                'feeds': [f['name'] for f in FEEDS],
                'sync': db.news_sync_state.find_one({'_id': 'current'}, {'_id': 0})}

    @app.get('/api/news/report.pdf')
    def news_report():
        from flask import jsonify, send_file
        from news_report import make_news_pdf
        ensure_translation_worker()
        status = request.args.get('status', 'pending')
        if status not in ('all', 'pending', 'accepted', 'rejected'):
            return jsonify(error='حالة المراجعة غير صالحة'), 400
        query = {} if status == 'all' else {'status': status}
        rows = list(db.news_items.find(query).sort('published_at', -1).limit(300))
        # A completed Arabic translation remains usable when the local model
        # version changes. Only block PDF creation when the text is absent,
        # failed, or no longer matches the source content.
        pending_translation = sum(
            not row.get('content_ar')
            or row.get('translation_status') != 'translated'
            or row.get('translation_digest') != row.get('content_digest')
            for row in rows
        )
        if pending_translation:
            return jsonify(error=f'الترجمة المحلية قيد التجهيز لـ {pending_translation} خبر؛ حدّث القائمة ثم أعد تصدير PDF بعد اكتمالها.'), 409
        for row in rows:
            row.update(assess_news(row))
        if not rows:
            return jsonify(error='لا توجد أخبار بهذه الحالة لإضافتها إلى التقرير'), 400
        body = make_news_pdf(rows, status, asset_count=db.asset_registry.count_documents({}))
        audit('news_export', status, count=len(rows))
        return send_file(__import__('io').BytesIO(body), mimetype='application/pdf',
                         as_attachment=True, download_name=f'cyber-news-{status}.pdf')

    @app.post('/api/news/<item_id>/review')
    def news_review(item_id):
        body = request.get_json(silent=True) or {}
        status = body.get('status')
        if status not in ('accepted', 'rejected'):
            return {'error': 'اختر اعتماد الخبر أو استبعاده'}, 400
        note = str(body.get('note', '')).strip()[:2000]
        result = db.news_items.update_one({'_id': item_id}, {'$set': {
            'status': status, 'review_note': note,
            'reviewed_at': datetime.now(timezone.utc).isoformat(),
        }})
        if not result.matched_count:
            return {'error': 'الخبر غير موجود'}, 404
        audit('news_review', item_id, status=status, note=note)
        return {'ok': True, 'status': status}
