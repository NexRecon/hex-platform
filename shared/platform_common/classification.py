"""Offline, source-independent ownership matching. No inference from GeoIP."""
import ipaddress
import re
from datetime import datetime, time, timedelta
from urllib.parse import urlsplit
from zoneinfo import ZoneInfo


def normalize_value(kind, value):
    value=str(value).strip().lower().rstrip('.')
    if kind=='ip':
        return str(ipaddress.ip_address(value))
    if kind=='domain':
        value=value.encode('idna').decode('ascii')
        if len(value)>253 or not all(re.fullmatch(r'[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?',p) for p in value.split('.')):
            raise ValueError('اكتب اسم الدومين بدون بروتوكول أو مسار')
        try: ipaddress.ip_address(value)
        except ValueError:return value
        raise ValueError('هذه قيمة IP وليست دومين')
    raise ValueError('نوع الأصل غير مدعوم')


def targets(event):
    result=set()
    for obs in event.get('observables',[]):
        kind,value=obs.get('type'),str(obs.get('value',''))
        try:
            if kind in ('ipv4','ipv6','ip','ipv4-addr','ipv6-addr'):result.add(('ip',normalize_value('ip',value)))
            elif kind in ('domain','domain-name'):result.add(('domain',normalize_value('domain',value)))
            elif kind in ('url','email','email-addr'):
                host=(urlsplit(value if '://' in value else '//'+value).hostname if kind=='url' else value.rsplit('@',1)[-1])
                if host:
                    try: result.add(('ip',normalize_value('ip',host)))
                    except ValueError:result.add(('domain',normalize_value('domain',host)))
        except (ValueError,UnicodeError):continue
    return sorted(result)


def classify(event, assets, categories):
    matched={}
    for kind,value in targets(event):
        options=[]
        for asset in assets:
            if asset.get('active',True) is False or asset.get('kind')!=kind:continue
            target=asset['value']
            if value==target or (kind=='domain' and asset.get('include_subdomains') and value.endswith('.'+target)):
                options.append(asset)
        if options:
            specificity=max(len(a['value']) for a in options)
            for asset in options:
                if len(asset['value'])==specificity:matched[asset['id']]=asset
    cats={c['id']:c for c in categories}
    ids=set()
    for a in matched.values():
        for cid in a.get('category_ids',[]):
            visited=set()
            while cid in cats and cid not in visited:
                visited.add(cid)
                if cats[cid].get('active',True):ids.add(cid)
                cid=cats[cid].get('parent_id')
    return {'asset_ids':sorted(matched), 'category_ids':sorted(ids),
            'matched_values':sorted({a['value'] for a in matched.values()}),
            'registry_revision':max([a.get('updated_at','') for a in assets]+[c.get('updated_at','') for c in categories]+[''])}


def apply_classification(event, assets, categories):
    match=classify(event,assets,categories)
    event.setdefault('meta',{})['classification']=match
    # Stable IDs survive category rename; presentation names live in the registry.
    tags=[t for t in event.get('tags',[]) if not t.startswith('province-id:') and t!='province:unclassified']
    tags += ['province-id:'+c for c in match['category_ids']] or ['province:unclassified']
    event['tags']=sorted(set(tags))
    return event


def within_period(stamp, start, end):
    if not stamp:return False
    tz=ZoneInfo('Asia/Damascus')
    begin=datetime.combine(datetime.fromisoformat(start).date(),time.min,tzinfo=tz)
    finish=datetime.combine(datetime.fromisoformat(end).date()+timedelta(days=1),time.min,tzinfo=tz)
    if finish<=begin:raise ValueError('نهاية الفترة قبل بدايتها')
    value=datetime.fromisoformat(str(stamp).replace('Z','+00:00'))
    if value.tzinfo is None:value=value.replace(tzinfo=ZoneInfo('UTC'))
    return begin<=value<finish
