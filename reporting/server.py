"""Local administrator reporting console. No paid API method is exposed."""
import hashlib
import hmac
import io
import json
import os
import secrets
import time
import uuid
from datetime import datetime, timedelta, timezone
from pathlib import Path
from zoneinfo import ZoneInfo

from flask import Flask, jsonify, render_template, request, session, send_file
from pymongo import MongoClient
from pymongo.errors import DuplicateKeyError
from platform_common.classification import apply_classification, classify, normalize_value, within_period
from platform_common.evidence import EvidenceStore


def now():
    return datetime.now(timezone.utc).isoformat()


def create_app(db=None, evidence=None, test_config=None):
    app = Flask(__name__)
    if db is None:
        db = MongoClient(os.environ['MONGO_URI'], serverSelectionTimeoutMS=5000)[os.getenv('MONGO_DB', 'osint')]
    if evidence is None:
        evidence = EvidenceStore(db, os.getenv('EVIDENCE_KEY_FILE', '/var/lib/reporting/evidence.key'), create=True)
    # Derivation separates session signing from encryption; secret never leaves the server.
    app.secret_key = hmac.new(evidence.cipher._signing_key, b'reporting-session-v1', hashlib.sha256).digest()
    app.config.update(SESSION_COOKIE_HTTPONLY=True, SESSION_COOKIE_SAMESITE='Strict',
                      PERMANENT_SESSION_LIFETIME=timedelta(hours=4), MAX_CONTENT_LENGTH=128*1024)
    if test_config:
        app.config.update(test_config)
    db.asset_registry.create_index([('kind', 1), ('value', 1)], unique=True)
    db.asset_categories.create_index('name', unique=True)
    db.report_reviews.create_index('event_id', unique=True)
    db.report_auth.create_index('expires_at', expireAfterSeconds=0)
    db.evidence_index.create_index('parent_event_id')

    def audit(action, target, **extra):
        db.report_audit.insert_one({'at': now(), 'actor': 'admin', 'action': action, 'target': target, **extra})

    @app.before_request
    def guard():
        if request.path in ('/', '/health') or request.path.startswith('/static/'):
            return
        if request.path not in ('/api/login', '/api/session') and not session.get('admin'):
            return jsonify(error='سجّل الدخول بحساب الإدارة أولاً'), 401
        if request.method not in ('GET', 'HEAD', 'OPTIONS'):
            if request.headers.get('Sec-Fetch-Site') == 'cross-site':
                return jsonify(error='طلب من موقع آخر غير مسموح'), 403
            origin = request.headers.get('Origin')
            if origin and origin.rstrip('/') != request.host_url.rstrip('/'):
                return jsonify(error='مصدر الطلب غير مسموح'), 403
            if not hmac.compare_digest(request.headers.get('X-CSRF-Token', ''), session.get('csrf', 'invalid')):
                return jsonify(error='حدّث الصفحة وأعد المحاولة'), 403

    @app.after_request
    def headers(response):
        response.headers['Cache-Control'] = 'no-store'
        response.headers['X-Content-Type-Options'] = 'nosniff'
        response.headers['X-Frame-Options'] = 'DENY'
        response.headers['Content-Security-Policy'] = "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'"
        return response

    @app.errorhandler(ValueError)
    def invalid(exc):
        return jsonify(error=str(exc)), 400

    @app.errorhandler(DuplicateKeyError)
    def duplicate(exc):
        return jsonify(error='هذا الاسم أو الأصل موجود مسبقاً'), 409

    @app.errorhandler(Exception)
    def unexpected(exc):
        from werkzeug.exceptions import HTTPException
        if isinstance(exc, HTTPException):
            return jsonify(error=exc.description), exc.code
        # Do not log provider payloads, credentials, or a traceback containing evidence.
        app.logger.error('reporting operation failed (%s)', type(exc).__name__)
        return jsonify(error='تعذرت العملية. تحقق من الاتصال أو سجل الخدمة؛ لم يُعرض نجاح وهمي.'), 503

    def data():
        result = request.get_json(silent=True)
        if not isinstance(result, dict):
            raise ValueError('صيغة الطلب غير صحيحة')
        return result

    def registry():
        return list(db.asset_registry.find({}, {'_id': 0})), list(db.asset_categories.find({}, {'_id': 0}))

    def get_event(eid):
        event = db.events.find_one({'id': eid}, {'_id': 0})
        if not event:
            raise ValueError('الاكتشاف غير موجود')
        return apply_classification(event, *registry())

    def evidence_meta(event):
        ref = event.get('meta', {}).get('evidence_ref')
        query = {'parent_event_id': event['id']}
        if ref:
            query = {'$or': [query, {'_id': ref}]}
        return list(db.evidence_index.find(query))

    def selection():
        start, end = request.args.get('start', ''), request.args.get('end', '')
        begin, finish = datetime.strptime(start, '%Y-%m-%d'), datetime.strptime(end, '%Y-%m-%d')
        if not 0 <= (finish-begin).days <= 366:
            raise ValueError('اختر فترة صحيحة لا تتجاوز سنة')
        cid = request.args.get('category', 'all')
        assets, cats = registry()
        if cid not in ('all', 'unclassified') and cid not in {c['id'] for c in cats}:
            raise ValueError('التصنيف غير موجود')
        return start, end, cid, assets, cats

    def in_category(match, cid):
        return cid == 'all' or (not match['category_ids'] if cid == 'unclassified' else cid in match['category_ids'])

    def scoped_match(match, cid, assets, cats):
        if cid == 'all':
            return match
        selected = [a for a in assets if a['id'] in match['asset_ids'] and
            in_category(classify({'observables':[{'type':a['kind'], 'value':a['value']}]}, assets, cats), cid)]
        return classify({'observables':[{'type':a['kind'], 'value':a['value']} for a in selected]}, assets, cats)

    def list_events(include_unmatched=True, count_exclusions=None):
        """Discoveries for the current selection.

        THREE FILTERS HERE USED TO DROP DATA IN SILENCE, which is worse than
        dropping it at all: a report that quietly omits a finding reads
        exactly like a report where no such finding exists. Each is loosened,
        and whatever is still excluded is COUNTED and reported on the page.

        `count_exclusions` is a dict the caller passes in to receive the
        tally, so the PDF can print "excluded: N, because ..." instead of
        presenting a filtered view as the whole picture.
        """
        start, end, cid, assets, cats = selection()
        found, seen = [], set()
        dropped = count_exclusions if count_exclusions is not None else {}
        for key in ('test_data', 'no_asset_match', 'other_category', 'outside_period',
                    'duplicate'):
            dropped.setdefault(key, 0)

        # Current deployment is a local review store. Fail visibly instead of silently truncating.
        if db.events.count_documents({}) > 50000:
            raise ValueError('عدد الاكتشافات تجاوز حد المراجعة المحلية؛ يلزم تفعيل فهرس التقارير قبل التصدير')
        for event in db.events.find({}, {'_id': 0}).sort('ingested_at', -1):
            if 'platform-test-data' in event.get('tags', []):
                dropped['test_data'] += 1
                continue
            apply_classification(event, assets, cats)
            metas = evidence_meta(event)
            if metas:
                combined = dict(event, observables=event.get('observables', []) +
                                [o for m in metas for o in m.get('observables', [])])
                event['meta']['classification'] = classify(combined, assets, cats)
            match = event['meta']['classification']

            # FILTER 1, loosened. An event that matched no REGISTERED asset was
            # discarded outright. But the registry is a list a human maintains,
            # so "no asset matched" often means "this asset is not registered
            # yet" - which is the one case where a human most needs to look.
            # It is now kept and reported separately rather than deleted.
            unmatched = not match['asset_ids']
            if unmatched and not include_unmatched:
                dropped['no_asset_match'] += 1
                continue
            if not in_category(match, cid):
                dropped['other_category'] += 1
                continue
            event['meta']['classification'] = scoped_match(match, cid, assets, cats)

            # FILTER 3, loosened. The period looked at ingest time and evidence
            # time only. A leak the source observed inside your window but that
            # reached the platform after it was dropped - and `observed_at` is
            # the date a reader actually cares about.
            dates = ([event.get('ingested_at'), event.get('observed_at')]
                     + [m['available_at'] for m in metas])
            if not any(within_period(d, start, end) for d in dates if d):
                dropped['outside_period'] += 1
                continue

            # FILTER 2, loosened. The identity ignored which PART of an entry a
            # finding came from, so every block of one notification collapsed
            # into a single row. Those are separate records on separate
            # accounts; merging them hid real findings behind one.
            meta = event.get('meta', {})
            identity = (event.get('source'),
                        str(meta.get('leakradar_id') or event['id']),
                        str(meta.get('entry_path') or ''), str(meta.get('seq')) if meta.get('seq') is not None else '',
                        event.get('event_type'))
            if identity in seen:
                dropped['duplicate'] += 1
                continue
            seen.add(identity)
            event['evidence_count'] = len(metas)
            event['unmatched_asset'] = unmatched
            event['review'] = db.report_reviews.find_one({'event_id': event['id']}, {'_id': 0}) or {}
            found.append(event)
        return found

    @app.get('/')
    def index():
        return render_template('index.html')

    @app.get('/health')
    def health():
        db.command('ping')
        return jsonify(ok=True)

    @app.get('/api/session')
    def session_info():
        session.setdefault('csrf', secrets.token_urlsafe(32))
        return jsonify(authenticated=bool(session.get('admin')), csrf=session['csrf'])

    @app.post('/api/login')
    def login():
        body = data()
        bucket = hashlib.sha256((request.remote_addr or 'local').encode()).hexdigest()
        row = db.report_auth.find_one({'_id': bucket}) or {}
        if row.get('until', 0) > time.time() and row.get('failures', 0) >= 8:
            return jsonify(error='محاولات كثيرة؛ أعد المحاولة بعد عشر دقائق'), 429
        email, password = os.getenv('REPORT_ADMIN_EMAIL', ''), os.getenv('REPORT_ADMIN_PASSWORD', '')
        if not email or not password:
            return jsonify(error='حساب الإدارة غير مضبوط في الخدمة'), 503
        valid_email = hmac.compare_digest(str(body.get('email', '')).encode(), email.encode())
        valid_pass = hmac.compare_digest(str(body.get('password', '')).encode(), password.encode())
        if not (valid_email and valid_pass):
            if row.get('until', 0) <= time.time():
                db.report_auth.update_one({'_id': bucket}, {'$set': {'failures': 0}}, upsert=True)
            db.report_auth.update_one({'_id': bucket}, {'$inc': {'failures': 1}, '$set': {
                'until': time.time()+600, 'expires_at': datetime.now(timezone.utc)+timedelta(minutes=10)}}, upsert=True)
            return jsonify(error='بيانات الدخول غير صحيحة'), 401
        db.report_auth.delete_one({'_id': bucket})
        session.clear()
        session.update(admin=True, csrf=secrets.token_urlsafe(32))
        session.permanent = True
        audit('login', 'admin')
        return jsonify(csrf=session['csrf'])

    @app.post('/api/logout')
    def logout():
        session.clear()
        return jsonify(ok=True)

    @app.get('/api/registry')
    def read_registry():
        assets, cats = registry()
        return jsonify(assets=assets, categories=cats)

    @app.post('/api/categories')
    def save_category():
        body = data()
        cid = body.get('id') or str(uuid.uuid4())
        name = str(body.get('name', '')).strip()
        if not 1 <= len(name) <= 80:
            raise ValueError('اسم التصنيف مطلوب، حتى ٨٠ حرفاً')
        parent = body.get('parent_id') or None
        cats = {c['id']: c for c in registry()[1]}
        trail, cursor = {cid}, parent
        while cursor:
            if cursor in trail or cursor not in cats:
                raise ValueError('التصنيف الأب غير صالح أو يؤدي إلى حلقة')
            trail.add(cursor)
            cursor = cats[cursor].get('parent_id')
        record = {'id': cid, 'name': name, 'parent_id': parent, 'active': body.get('active', True) is True, 'updated_at': now()}
        db.asset_categories.update_one({'id': cid}, {'$set': record}, upsert=True)
        audit('save_category', cid)
        return jsonify(record)

    @app.post('/api/assets')
    def save_asset():
        body = data()
        aid = body.get('id') or str(uuid.uuid4())
        kind = body.get('kind')
        value = normalize_value(kind, body.get('value', ''))
        ids = body.get('category_ids', [])
        if not isinstance(ids, list) or any(not isinstance(c, str) for c in ids):
            raise ValueError('التصنيفات غير صحيحة')
        cats = {c['id'] for c in registry()[1] if c.get('active', True)}
        if not set(ids) <= cats:
            raise ValueError('اختر تصنيفاً فعالاً')
        record = {'id': aid, 'kind': kind, 'value': value, 'category_ids': sorted(set(ids)),
                  'include_subdomains': kind == 'domain' and body.get('include_subdomains') is True,
                  'active': body.get('active', True) is True, 'updated_at': now()}
        db.asset_registry.update_one({'id': aid}, {'$set': record}, upsert=True)
        audit('save_asset', aid)
        return jsonify(record)

    def monitored_from_files():
        """What the config files say we own, as (kind, value) pairs.

        The SAME files the pipeline's RiskEngine scores against, so the registry
        and the scoring list cannot describe different estates.
        """
        found, problems = set(), []
        for path in sorted(Path(os.getenv('ASSETS_CONFIG_DIR', '/app/config')).glob('assets*.json')):
            try:
                content = json.loads(path.read_text(encoding='utf-8-sig'))
            except (OSError, json.JSONDecodeError) as exc:
                # A file we cannot read is an estate we are NOT covering. Saying
                # so beats importing a shorter list that looks like a smaller
                # company.
                problems.append(f'{path.name}: {exc}')
                continue
            for key, kind in [('domains', 'domain'), ('ips', 'ip')]:
                for value in content.get(key) or []:
                    try:
                        value = normalize_value(kind, value)
                    except (ValueError, UnicodeError) as exc:
                        problems.append(f'{path.name}: {value!r}: {exc}')
                        continue
                    if value.endswith('.example.com') or value.endswith('.example'):
                        continue
                    found.add((kind, value))
        return found, problems

    def sync_assets():
        """Make the registry match the monitored list. Adds, revives, retires.

        WHY THIS IS NOT A BUTTON ANY MORE
        ---------------------------------
        There were two references to the same estate and only one of them kept
        itself current:

            risk scoring   -> config/assets*.json, refreshed hourly by the
                              collector straight from the LeakRadar monitors
            classification -> this registry, refreshed only when a human clicked
                              "جلب الأصول المراقبة الحالية"

        So between adding a monitor and remembering to click, a leak for that
        asset scored correctly as ours AND came out `province:unclassified` --
        present in the risk queue, absent from the province report. Nothing
        errored. That is the same drift this project already fixed once, one
        layer up, and a manual step is what reintroduced it.

        RETIRING, NOT DELETING: a value that disappears from the files is marked
        `active: False` and keeps its id, its categories and its country. Deleting
        it would silently throw away the classification work, and re-adding the
        monitor later would come back as an unclassified stranger. An inactive
        asset stops matching (classification already honours `active`), which is
        the behaviour we want, and the row stays visible and revivable.
        """
        found, problems = monitored_from_files()
        added = revived = retired = 0
        for kind, value in sorted(found):
            result = db.asset_registry.update_one(
                {'kind': kind, 'value': value},
                {'$setOnInsert': {'id': str(uuid.uuid4()), 'kind': kind, 'value': value,
                                  'category_ids': [], 'include_subdomains': kind == 'domain',
                                  'updated_at': now()},
                 '$set': {'active': True, 'monitored': True}},
                upsert=True)
            added += bool(result.upserted_id)
        # RETIRING NEEDS A COMPLETE READING. If any file failed to parse, the
        # values it holds are missing from `found` -- not because the monitor was
        # removed, but because we could not read the file. Retiring on that is
        # how a single BOM or a half-saved edit silently switches off half the
        # estate, which is a worse outcome than a stale registry.
        if problems:
            app.logger.warning('asset files unreadable; nothing retired: %s', problems)
        else:
            for row in db.asset_registry.find({'monitored': True},
                                              {'_id': 0, 'kind': 1, 'value': 1, 'active': 1}):
                if (row['kind'], row['value']) in found:
                    continue
                db.asset_registry.update_one({'kind': row['kind'], 'value': row['value']},
                                             {'$set': {'active': False, 'monitored': False,
                                                       'retired_at': now()}})
                retired += 1
        revived = db.asset_registry.count_documents({'monitored': True, 'active': True})
        report = {'imported': added, 'retired': retired, 'monitored': revived,
                  'problems': problems}
        if added or retired or problems:
            audit('sync_assets', str(added), retired=retired, problems=problems)
        return report

    # Run it once at startup so a restart is enough to pick up new monitors even
    # if nothing ever calls the endpoint.
    app.sync_assets = sync_assets
    if not (test_config or {}).get('SKIP_STARTUP_SYNC'):
        try:
            sync_assets()
        except Exception:  # noqa: BLE001
            # Never block the console from starting: an unreadable config file
            # must not take the reporting UI down with it.
            app.logger.warning('startup asset sync failed; the registry may be stale')

    @app.post('/api/import-assets')
    def import_assets():
        return jsonify(sync_assets())

    @app.get('/api/assets-drift')
    def assets_drift():
        """Do the scoring list and the registry describe the same estate?

        Read-only. This is what verify_wiring asserts on, so the drift is caught
        by a check rather than by a province report quietly missing an asset.
        """
        found, problems = monitored_from_files()
        active = {(r['kind'], r['value']) for r in
                  db.asset_registry.find({'active': True}, {'_id': 0, 'kind': 1, 'value': 1})}
        return jsonify(in_files=len(found), active_in_registry=len(active),
                       missing_from_registry=sorted(f'{k}:{v}' for k, v in found - active),
                       extra_in_registry=sorted(f'{k}:{v}' for k, v in active - found),
                       file_problems=problems,
                       agreed=not (found - active) and not problems)

    @app.get('/api/events')
    def events():
        result = list_events()
        return jsonify(events=result, count=len(result))

    @app.post('/api/reclassify')
    def reclassify():
        assets, cats = registry()
        count = 0
        for event in db.events.find({}, {'_id': 0}):
            apply_classification(event, assets, cats)
            db.events.update_one({'id': event['id']}, {'$set': {
                'meta.classification': event['meta']['classification'], 'tags': event['tags']}})
            count += 1
        audit('reclassify', 'events', count=count)
        return jsonify(updated=count)

    @app.get('/api/events/<eid>')
    def event_details(eid):
        event = get_event(eid)
        metas = evidence_meta(event)
        # Scope applies to each evidence stanza too, including more-specific child ownership.
        cid = request.args.get('category', 'all')
        assets, cats = registry()
        documents = []
        for meta in metas:
            payload = evidence.read(meta['_id'])
            record = payload.get('record', {})
            ematch = classify({'observables': [{'type': 'url', 'value': record.get('url', '')},
                                               {'type': 'email', 'value': record.get('username', '')}]}, assets, cats)
            if not in_category(ematch, cid):
                continue
            documents.append({'id': meta['_id'], 'sha256': meta['sha256'], 'available_at': meta['available_at'],
                'classification': scoped_match(ematch, cid, assets, cats), 'payload': payload})
        audit('view_evidence', eid, evidence_count=len(documents))
        return jsonify(event=event, evidence=documents,
                       review=db.report_reviews.find_one({'event_id': eid}, {'_id': 0}) or {})

    @app.post('/api/events/<eid>/review')
    def review(eid):
        get_event(eid)
        body = data()
        validation, remediation = body.get('validation', 'pending'), body.get('remediation', 'pending')
        if validation not in ('pending', 'confirmed', 'rejected') or remediation not in ('pending', 'working', 'resolved'):
            raise ValueError('حالة غير صحيحة')
        notes = str(body.get('notes', ''))
        if len(notes) > 10000:
            raise ValueError('الملاحظات طويلة جداً')
        db.report_reviews.update_one({'event_id': eid}, {'$set': {'event_id': eid, 'validation': validation,
            'remediation': remediation, 'notes': notes, 'updated_at': now()}}, upsert=True)
        audit('review', eid)
        return jsonify(ok=True)

    @app.post('/api/events/<eid>/reread')
    def reread(eid):
        event = get_event(eid)
        meta = event.get('meta', {})
        if event.get('source') != 'leakradar' or not meta.get('entry_path') or meta.get('seq') is None:
            raise ValueError('القراءة المجانية متاحة لنتيجة raw_files التي تحمل مرجع الملف فقط')
        from leakradar.client import LeakRadarClient
        from leakradar.stealer_log import matching_evidence
        client = LeakRadarClient(token=os.environ['LEAKRADAR_TOKEN'], dry_run=True)
        # approved=False is mandatory: never send auto_unlock=true from this service.
        result = client.raw_part(int(meta['container_id']), meta['entry_path'], int(meta['seq']), approved=False)
        records = matching_evidence(result.get('text') or result.get('content') or '', meta.get('monitored_value', ''))
        if not records:
            raise ValueError('لم يصل محتوى مطابق. قد يكون الملف مقفلاً أو بنيته مختلفة؛ لم يتم شراء فك قفل.')
        for index, record in records.items():
            evidence.save('leakradar', str(meta.get('leakradar_id', eid))+'#'+str(index), eid,
                {'kind': 'raw_stanza', 'record': record, 'container_id': meta['container_id'],
                 'entry_path': meta['entry_path'], 'seq': meta['seq'], 'monitored_value': meta.get('monitored_value')})
        audit('free_reread', eid, count=len(records))
        return jsonify(saved=len(records), points_spent=client.points_spent)

    @app.get('/api/report.pdf')
    def report():
        from reports import make_pdf
        start, end, cid, assets, cats = selection()
        dropped = {}
        entries, included = [], {}
        for event in list_events(include_unmatched=True, count_exclusions=dropped):
            docs = event_details(event['id']).get_json()['evidence']
            shared = sorted({included[d['id']] for d in docs if d['id'] in included})
            docs = [d for d in docs if d['id'] not in included]
            included.update({d['id']: len(entries)+1 for d in docs})
            entries.append({'event': event, 'evidence': docs, 'evidence_shared_with': shared,
                            'review': event.get('review', {})})
        title = next((c['name'] for c in cats if c['id'] == cid), 'غير مصنفة' if cid == 'unclassified' else 'جميع التصنيفات')
        body = make_pdf(title, start, end, entries, dropped=dropped)
        audit('export_pdf', cid, start=start, end=end, discoveries=len(entries))
        return send_file(io.BytesIO(body), mimetype='application/pdf', as_attachment=True,
                         download_name=f'leaks-{start}-{end}.pdf')

    @app.get('/api/asset-report.pdf')
    def asset_report():
        """The same discoveries, organised by the asset they concern.

        A separate endpoint rather than a flag on /api/report.pdf: the two
        answer different questions and both are worth keeping. report.pdf is
        the per-discovery record with full evidence; this one is the operating
        picture - which of our hosts has what on it, and what to do about it.

        `reveal=0` masks the passwords, for the copy that leaves the building.
        """
        from asset_report import make_asset_pdf
        start, end, cid, assets, cats = selection()
        reveal = request.args.get('reveal', '1') not in ('0', 'false', 'no')
        dropped = {}
        entries = []
        for event in list_events(include_unmatched=True, count_exclusions=dropped):
            # An evidence record may concern several assets. Keep its content
            # in every context; the asset renderer deduplicates findings.
            docs = event_details(event['id']).get_json()['evidence']
            entries.append({'event': event, 'evidence': docs,
                            'review': event.get('review', {})})
        title = next((c['name'] for c in cats if c['id'] == cid),
                     'غير مصنفة' if cid == 'unclassified' else 'جميع التصنيفات')
        body = make_asset_pdf(start, end, entries, reveal=reveal, title=title,
                              dropped=dropped)
        audit('export_asset_pdf', cid, start=start, end=end,
              discoveries=len(entries), reveal=reveal)
        suffix = '' if reveal else '-masked'
        return send_file(io.BytesIO(body), mimetype='application/pdf', as_attachment=True,
                         download_name=f'assets-{start}-{end}{suffix}.pdf')

    from intelligence_routes import register_intelligence
    register_intelligence(app, db, audit)
    from news import register_news
    register_news(app, db, audit)
    from vulnerability_routes import register_vulnerability_routes
    register_vulnerability_routes(app, audit, db)
    return app


if __name__ == '__main__':
    create_app().run(host='0.0.0.0', port=8090)
