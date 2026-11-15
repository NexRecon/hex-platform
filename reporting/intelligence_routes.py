"""Authenticated review/export routes; uses the reporting console's guards."""
import io
import json
import threading
from pathlib import Path
from flask import jsonify, request, send_file
from geography.sync import API
from intelligence import sync_claims, list_claims, save_review
from intelligence_pdf import make_intelligence_pdf
from intelligence_workspace import refresh_workspace
from datetime import datetime, timezone


def register_intelligence(app, db, audit):
    sync_lock = threading.Lock()
    # Publishing the optional native OpenCTI workspace can be slow when the
    # server is rebuilding a dashboard manifest. It must not hold the data
    # synchronization lock: the report filters can work from the verified
    # local snapshot while the visual workspace catches up in the background.
    workspace_lock = threading.Lock()
    # A terminated worker cannot still be performing its prior local job.
    db.intelligence_jobs.update_one({'_id': 'current', 'running': True},
                                    {'$set': {'running': False, 'error': None},
                                     '$unset': {'interrupted_at': ''}})

    def refresh_map(api):
        with workspace_lock:
            db.intelligence_workspace.update_one({'_id':'current'}, {'$set':{'stale':True}}, upsert=True)
            result = refresh_workspace(db, api)
            db.intelligence_workspace.update_one({'_id':'current'}, {'$set':{'stale':False},
                'workspace_error': None})
            return result

    def publish_map_async(api):
        """Refresh the optional native map without blocking report filters."""
        def work():
            try:
                refresh_map(api)
            except Exception as exc:
                # The local snapshot is still valid. Keep the workspace
                # marked stale so the UI never presents an old map as current.
                app.logger.error('intelligence workspace refresh failed (%s)', type(exc).__name__)
                db.intelligence_workspace.update_one({'_id':'current'}, {'$set':{
                    'stale': True, 'workspace_error': type(exc).__name__}}, upsert=True)
        threading.Thread(target=work, name='intelligence-workspace-refresh', daemon=True).start()

    def selection():
        return dict(start=request.args.get('start', ''), end=request.args.get('end', ''),
                    country=request.args.get('country', 'all'),
                    status=request.args.get('status', 'accepted'), source=request.args.get('source', 'all'))

    def available_filters():
        countries, sources = {}, {}
        for row in db.intelligence_claims.find({'active': True}, {'country': 1, 'author': 1, 'reports.author': 1}):
            country = row.get('country') or {}
            if country.get('id'):
                countries[country['id']] = country.get('name', country['id'])
            for author in [row.get('author')] + [r.get('author') for r in row.get('reports', [])]:
                if author and author.get('id'):
                    sources[author['id']] = author.get('name', author['id'])
        return ( [{'id': k, 'name': v} for k, v in sorted(countries.items(), key=lambda x: x[1])],
                 [{'id': k, 'name': v} for k, v in sorted(sources.items(), key=lambda x: x[1])] )

    @app.get('/api/intelligence/options')
    def intelligence_options():
        if sync_lock.locked():
            return jsonify(error='تحديث المعلومات جارٍ؛ انتظر اكتماله'), 409
        countries, sources = available_filters()
        return jsonify(countries=countries, sources=sources,
                       workspace=db.intelligence_workspace.find_one({'_id':'current'}, {'_id':0}))

    @app.get('/api/intelligence')
    def intelligence_list():
        if sync_lock.locked():
            return jsonify(error='تحديث المعلومات جارٍ؛ انتظر اكتماله'), 409
        rows = list_claims(db, **selection())
        countries, sources = available_filters()
        return jsonify(claims=rows, count=len(rows),
                       countries=countries, sources=sources,
                       sync=db.intelligence_sync_state.find_one({'_id':'current'}, {'_id':0}),
                       workspace=db.intelligence_workspace.find_one({'_id':'current'}, {'_id':0}))

    @app.get('/api/intelligence/sync-status')
    def intelligence_sync_status():
        return jsonify(db.intelligence_jobs.find_one({'_id':'current'}, {'_id':0}) or {'running':False})

    @app.post('/api/intelligence/sync')
    def intelligence_sync():
        if not sync_lock.acquire(blocking=False):
            return jsonify(error='تحديث المعلومات جارٍ؛ انتظر اكتماله'), 409
        db.intelligence_jobs.update_one({'_id':'current'}, {'$set':{'running':True, 'error':None,
            'started_at':datetime.now(timezone.utc).isoformat()}}, upsert=True)
        def work():
            success = False
            try:
                api = app.config.get('INTELLIGENCE_API') or API()
                result = sync_claims(db, api)
                audit('intelligence_sync', 'targets-country', **result)
                # Mark the data job complete before publishing the optional
                # native workspace. The country/source filters are backed by
                # the snapshot just written above and are ready immediately.
                db.intelligence_jobs.update_one({'_id':'current'}, {'$set':{
                    'result': result, 'running': False, 'error': None}})
                success = True
            except Exception as exc:
                app.logger.error('intelligence sync failed (%s)', type(exc).__name__)
                db.intelligence_jobs.update_one({'_id':'current'}, {'$set':{
                    'error':type(exc).__name__, 'running': False}})
            finally:
                sync_lock.release()
            if success:
                # The local snapshot is the authoritative source for filters
                # and reports. Native workspace publication is optional and
                # can be retried separately; it must never keep this job busy.
                db.intelligence_workspace.update_one(
                    {"_id": "current"},
                    {"$set": {"stale": True, "workspace_error": "deferred_after_sync"}},
                    upsert=True,
                )
        threading.Thread(target=work, name='intelligence-sync', daemon=True).start()
        return jsonify(running=True), 202

    @app.post('/api/intelligence/<claim_id>/review')
    def intelligence_review(claim_id):
        body = request.get_json(silent=True)
        if not isinstance(body, dict):
            raise ValueError('صيغة المراجعة غير صحيحة')
        if not sync_lock.acquire(blocking=False):
            return jsonify(error='التحديث جارٍ؛ أعد المراجعة بعد انتهائه'), 409
        try:
            if not isinstance(body.get('source_digest'), str) or not body['source_digest']:
                raise ValueError('حدّث تفاصيل المعلومة قبل حفظ المراجعة')
            result = save_review(db, claim_id, body.get('status'), body.get('reason', ''), reviewer='admin', expected_digest=body['source_digest'])
            audit('intelligence_review', claim_id, status=body.get('status'), reason=body.get('reason', ''))
            try:
                refresh_map(app.config.get('INTELLIGENCE_API') or API())
            except Exception as exc:
                app.logger.error('review saved but map publication failed (%s)', type(exc).__name__)
                result['workspace_warning'] = 'حُفظ القرار، لكن تعذر تحديث نسخة الخريطة. اعتمد نتائج مركز التقارير وأعد المزامنة.'
            return jsonify(result)
        finally:
            sync_lock.release()

    @app.get('/api/intelligence/report.pdf')
    def intelligence_report():
        selected = selection()
        if sync_lock.locked():
            return jsonify(error='التحديث جارٍ؛ انتظر قبل تصدير التقرير'), 409
        # Rejected and mixed views are never exported. Unverified claims have
        # their own explicitly marked internal review draft.
        if selected['status'] not in ('accepted', 'verified', 'probable', 'unverified'):
            raise ValueError('اختر حالة مراجعة محددة قبل طباعة التقرير')
        rows = list_claims(db, **selected)
        # Kept as a refusal, deliberately. I loosened this to "print an honest
        # empty report" and two tests caught it: an empty ACCEPTED report is
        # not a neutral document, it reads as "we reviewed and found nothing"
        # when the truth is that nothing passed review. The gate is a safety
        # property, not an inconvenience, and the measurement that justified
        # loosening the other filters showed this one costs nothing.
        if not rows:
            raise ValueError('لا توجد معلومات مطابقة لهذه الفلاتر؛ راجع الحالة أو وسّع الفترة')
        pending = selected['status'] == 'unverified'
        # Which countries our own assets sit in, so the report can put what
        # concerns us first instead of burying it among thousands of relations.
        our_countries = sorted({c for a in db.asset_registry.find(
            {'active': {'$ne': False}}, {'country': 1, 'country_code': 1})
            for c in (a.get('country'), a.get('country_code')) if isinstance(c, str) and c})
        # Use the same country catalog as the map: registry stores alpha-3,
        # while imported targeting relationships may carry names/alpha-2.
        root = Path(__file__).resolve().parent
        country_file = next((p for p in (root/'geography'/'countries.json',
            root.parent/'geography'/'countries.json', root.parent/'opencti-custom'/'countries.json')
            if p.is_file()), None)
        if country_file:
            codes = {c.upper() for c in our_countries}
            our_countries = sorted(set(our_countries) | {
                row['name'] for row in json.loads(country_file.read_text(encoding='utf-8'))
                if row['code'].upper() in codes})
        body = make_intelligence_pdf(selected['start'], selected['end'], rows,
                                     include_unverified=pending,
                                     our_countries=our_countries)
        audit('intelligence_export', selected['country'], count=len(rows), **{k: selected[k] for k in ('start', 'end', 'status')})
        return send_file(io.BytesIO(body), mimetype='application/pdf', as_attachment=True,
                         download_name=f"intelligence-review-{selected['start']}-{selected['end']}.pdf" if pending else
                         f"intelligence-{selected['start']}-{selected['end']}.pdf")
