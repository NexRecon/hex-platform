"""A code-managed native OpenCTI dashboard selecting only reviewed relation IDs.

Upstream targets relationships and the native home dashboard are preserved.
No frontend patch is needed; this uses OpenCTI's built-in workspace widgets.
"""
import base64
import json
from datetime import datetime, timezone
from geography.sync import group, rule
from intelligence import accepted_claim_ids

NAME = 'OSINT - Reviewed country targeting'
EMPTY = '00000000-0000-4000-8000-000000000000'


def manifest(ids):
    if len(ids) > 10000:
        raise ValueError('Reviewed map exceeds 10000 relations; use a server-side indexed scope before expanding')
    selected = group(rule('relationship_type', ['targets']), rule('toTypes', ['Country']), rule('ids', ids or [EMPTY]))
    widgets = {}
    for key, kind, title, layout in (
        ('map', 'map', 'استهداف الدول — علاقات مؤكدّة ومرجّحة بعد المراجعة', (0, 2, 8, 7)),
        ('countries', 'distribution-list', 'العلاقات المراجعة بحسب الدولة', (8, 2, 4, 7)),
    ):
        widgets[key] = {'id': key, 'type': kind, 'perspective': 'relationships',
                        'parameters': {'title': title}, 'layout': dict(i=key, **dict(zip(('x','y','w','h'), layout))),
                        'dataSelection': [{'label': '', 'attribute': 'internal_id', 'date_attribute': 'created_at',
                                           'perspective': 'relationships', 'isTo': True, 'number': 250,
                                           'centerLat': 25, 'centerLng': 20, 'zoom': 2, 'filters': selected,
                                           'dynamicFrom': group(), 'dynamicTo': group()}]}
    widgets['instructions'] = {'id': 'instructions', 'type': 'text', 'perspective': None,
        'parameters': {'content': '## استهداف الدول بعد المراجعة\nتضم الخريطة العلاقات **المؤكدة والمرجحة** المعتمدة في مركز التقارير. المرجح يبقى ادعاءً يحتاج تأكيداً. التاريخ هو **وصول العلاقة إلى OpenCTI** وليس تاريخ الهجوم.\n[مراجعة الأدلة وتصدير التقرير حسب الدولة والتاريخ والمصدر](http://127.0.0.1:8090/?tab=intelligence)\nالخريطة الأساسية تعرض علاقات المصادر الخام؛ هذه اللوحة تعرض الاختيار المراجع. تُحدّث تلقائياً بعد المزامنة أو حفظ قرار المراجعة.'},
        'layout': {'i':'instructions','x':0,'y':0,'w':12,'h':2}, 'dataSelection': []}
    widgets['instructions']['parameters']['content'] += '\n\n**نسخة منشورة عند ' + datetime.now(timezone.utc).isoformat() + '**. عند تعطل المزامنة قد تتأخر هذه النسخة عن قرارات المراجعة. تحقق من الحالة الحالية في مركز التقارير قبل اتخاذ قرار؛ تصدير PDF يعتمد القرارات الحالية.'
    return {'widgets': widgets, 'config': {}}


def refresh_workspace(db, api):
    ids = accepted_claim_ids(db)
    encoded = base64.b64encode(json.dumps(manifest(ids), ensure_ascii=False).encode()).decode()
    previous = db.intelligence_workspace.find_one({'_id': 'current'}) or {}
    workspace_id = previous.get('workspace_id')
    if not workspace_id:
        found = list(api.items('workspaces', 'id name', group(rule('name', [NAME]))))
        found = [x for x in found if x['name'] == NAME]
        if len(found) > 1:
            raise ValueError('Ambiguous reviewed targeting dashboard')
        item = found[0] if found else api.query('mutation($i:WorkspaceAddInput!){workspaceAdd(input:$i){id}}',
            {'i': {'type':'dashboard','name':NAME,'description':'Managed by reporting review workflow. Date = ingestion. Probable claims remain unconfirmed.'}})['workspaceAdd']
        workspace_id = item['id']
        db.intelligence_workspace.update_one({'_id': 'current'}, {'$set': {'workspace_id': workspace_id}}, upsert=True)
    api.query('mutation($id:ID!,$i:[EditInput!]!){workspaceFieldPatch(id:$id,input:$i){id}}',
              {'id': workspace_id, 'i': [{'key': 'manifest', 'value': [encoded]}]})
    db.intelligence_workspace.update_one({'_id':'current'}, {'$set':{'accepted_count':len(ids)}})
    return {'workspace_id': workspace_id, 'accepted_count': len(ids)}
