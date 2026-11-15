#!/usr/bin/env python3
"""Set up a private OpenCTI 6.2.18 LeakRadar dashboard and UI trigger.

Read-only by default. --apply creates missing configuration and tags configured
assets. Existing dashboards/triggers are preserved, including human edits.
No LeakRadar API calls, unlocks, credentials, or external notification delivery.
"""
import argparse
import base64
import ipaddress
import json
import os
from pathlib import Path

NAME = 'LeakRadar - Asset monitoring'
TRIGGER = 'LeakRadar - New monitored-asset reports'


def rule(key, values, operator='eq'):
    return {'key': [key], 'values': values, 'operator': operator, 'mode': 'or'}


def group(*rules):
    return {'mode': 'and', 'filters': list(rules), 'filterGroups': []}


def views(source_id, labels):
    base = [rule('entity_type', ['Report']), rule('createdBy', [source_id]),
            rule('objectLabel', [labels['asset-match']])]
    excluded = [labels[name] for name in ('platform-test-data', 'notification-test') if name in labels]
    # Separate AND clauses: OR between negative values can accept a record
    # that lacks one excluded label but has the other.
    base.extend(rule('objectLabel', [label], 'not_eq') for label in excluded)
    return {
        'all': group(*base),
        'pending': group(*base, rule('objectLabel', [labels['locked']]),
                         rule('objectLabel', [labels['unlock-done']], 'not_eq'),
                         rule('objectLabel', [labels['unlocked']], 'not_eq')),
        'unlocked': group(*base, rule('objectLabel', [labels['unlocked'], labels['unlock-done']])),
        'critical': group(*base, rule('objectLabel', [labels['risk:critical']])),
    }


def manifest(filters, asset_label):
    widgets = {}
    def add(key, kind, title, selected, x, y, w, h):
        widgets[key] = {
            'id': key, 'type': kind, 'perspective': 'entities',
            'parameters': {'title': title},
            'layout': {'i': key, 'x': x, 'y': y, 'w': w, 'h': h},
            'dataSelection': [{'label': '', 'attribute': 'entity_type',
                'date_attribute': 'created_at', 'perspective': 'entities',
                'isTo': True, 'number': 20, 'filters': selected,
                'dynamicFrom': group(), 'dynamicTo': group()}],
        }
    titles = [('all', 'تقارير مرتبطة بالأصول'), ('pending', 'بانتظار فك القفل'),
              ('unlocked', 'تقارير مفتوحة أو تم فكها'), ('critical', 'تقارير حرجة')]
    for i, (key, title) in enumerate(titles):
        add(key, 'number', title, filters[key], i * 3, 0, 3, 2)
    add('latest', 'list', 'أحدث التقارير المرتبطة بالأصول', filters['all'], 0, 2, 8, 5)
    add('assets', 'list', 'الأصول المراقبة — افتح الأصل لرؤية تقاريره',
        group(rule('objectLabel', [asset_label]),
              rule('entity_type', ['Domain-Name', 'IPv4-Addr', 'IPv6-Addr', 'Email-Addr'])), 8, 2, 4, 5)
    add('pending-list', 'list', 'تقارير تحتاج مراجعة قبل الفك', filters['pending'], 0, 7, 6, 5)
    add('critical-list', 'list', 'التقارير الحرجة — وجود بيانات لا يثبت صلاحية الدخول',
        filters['critical'], 6, 7, 6, 5)
    return {'widgets': widgets, 'config': {}}


def exact(items, key, value):
    found = [item for item in items if item.get(key) == value]
    if len(found) > 1:
        raise ValueError('Ambiguous configuration: ' + value)
    return found[0] if found else None


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--assets', required=True, help='Generated assets.leakradar.json')
    parser.add_argument('--apply', action='store_true')
    args = parser.parse_args()
    assets = json.loads(Path(args.assets).read_text(encoding='utf-8-sig'))
    from pycti import OpenCTIApiClient
    api = OpenCTIApiClient(os.environ['OPENCTI_URL'], os.environ['OPENCTI_TOKEN'], log_level='error')
    source = exact(api.identity.list(search='leakradar', first=100), 'name', 'leakradar (OSINT platform)')
    if not source:
        raise ValueError('LeakRadar author not found')
    labels = {}
    for name in ('asset-match', 'locked', 'unlock-done', 'unlocked', 'risk:critical'):
        item = exact(api.label.list(search=name, first=100), 'value', name)
        if not item:
            raise ValueError('Required label absent: ' + name)
        labels[name] = item['id']
    for name in ('platform-test-data', 'notification-test'):
        item = exact(api.label.list(search=name, first=100), 'value', name)
        if item:
            labels[name] = item['id']
    filters = views(source['id'], labels)
    counts = {}
    for key, selected in filters.items():
        result = api.query('query($filters:FilterGroup){stixCoreObjectsNumber(types:["Report"],filters:$filters){total}}', {'filters': selected})
        counts[key] = result['data']['stixCoreObjectsNumber']['total']
    print('REPORT_COUNTS', json.dumps(counts))
    config = api.query('query{me{id} notificationNotifiers{id name} workspaces(first:100){edges{node{id name type manifest}}} triggersKnowledge(first:100){edges{node{id name filters event_types}}}}')['data']
    ui = exact(config['notificationNotifiers'], 'name', 'User interface')
    if not ui:
        raise ValueError('User interface notifier unavailable')
    workspace = exact([e['node'] for e in config['workspaces']['edges']], 'name', NAME)
    trigger = exact([e['node'] for e in config['triggersKnowledge']['edges']], 'name', TRIGGER)
    planned = [('Domain-Name', str(v).strip().lower().rstrip('.')) for v in assets.get('domains', [])]
    planned += [('IPv4-Addr' if ipaddress.ip_address(v).version == 4 else 'IPv6-Addr', str(ipaddress.ip_address(v))) for v in assets.get('ips', [])]
    planned += [('Email-Addr', str(v).strip().lower()) for v in assets.get('emails', [])]
    planned = sorted(set(planned))
    print('PLAN', json.dumps({'assets': len(planned), 'create_dashboard': workspace is None,
                             'create_trigger': trigger is None, 'apply': args.apply}))
    if not args.apply:
        return
    asset_label = exact(api.label.list(search='monitored-asset', first=100), 'value', 'monitored-asset')
    if not asset_label:
        asset_label = api.label.create(value='monitored-asset', color='#26a69a')
    ids = []
    for kind, value in planned:
        observable = api.stix_cyber_observable.read(filters=group(rule('entity_type', [kind]), rule('value', [value])))
        if not observable:
            observable = api.stix_cyber_observable.create(observableData={'type': kind, 'value': value},
                simple_observable_description='Asset monitored in LeakRadar; ownership is not inferred.')
        if not observable:
            raise RuntimeError('Observable creation failed')
        if not any(x['id'] == asset_label['id'] for x in observable.get('objectLabel', [])):
            api.stix_cyber_observable.add_label(id=observable['id'], label_id=asset_label['id'])
        ids.append(observable['id'])
    if workspace is None:
        workspace = api.query('mutation($input:WorkspaceAddInput!){workspaceAdd(input:$input){id name manifest}}', {
            'input': {'type': 'dashboard', 'name': NAME,
            'description': 'LeakRadar triage: reports, pending unlocks, critical findings, and monitored assets. Counts are reports, not unique breaches.'}})['data']['workspaceAdd']
    if not workspace.get('manifest'):
        encoded = base64.b64encode(json.dumps(manifest(filters, asset_label['id']), ensure_ascii=False).encode()).decode()
        api.query('mutation($id:ID!,$input:[EditInput!]!){workspaceFieldPatch(id:$id,input:$input){id}}', {
            'id': workspace['id'], 'input': [{'key': 'manifest', 'value': [encoded]}]})
    if trigger is None:
        trigger = api.query('mutation($input:TriggerLiveAddInput!){triggerKnowledgeLiveAdd(input:$input){id name}}', {
            'input': {'name': TRIGGER, 'description': 'New LeakRadar reports matching monitored assets. UI only. A finding is not proof of a live compromise.',
            'event_types': ['create'], 'notifiers': [ui['id']], 'recipients': [config['me']['id']],
            'instance_trigger': False, 'filters': json.dumps(filters['all'])}})['data']['triggerKnowledgeLiveAdd']
    print('DASHBOARD', workspace['id'])
    print('TRIGGER', trigger['id'])
    print('ASSETS_TAGGED', len(ids))


if __name__ == '__main__':
    main()
