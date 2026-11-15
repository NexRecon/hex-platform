"""Synchronize explicit OpenCTI asset-country labels to report relationships.

No GeoIP, no paid API, no secrets/evidence copied. Only relations in our ledger
can be removed on reassignment. OpenCTI remains authoritative for country choice.
"""
import json, os, time, uuid
from pathlib import Path
from datetime import datetime, timezone
from urllib.request import Request, urlopen
from platform_common.classification import classify

MARKER = 'osint-owner-geography'
PREFIX = 'asset-country:'

def rule(key, values, operator='eq'):
    return {'key':[key],'values':values,'operator':operator,'mode':'or'}

def group(*rules):
    return {'mode':'and','filters':list(rules),'filterGroups':[]}

def owner_code(labels, countries):
    codes = {x['value'][len(PREFIX):].upper() for x in labels if x['value'].startswith(PREFIX)}
    # Conflicting or invalid labels fail closed, never choose one arbitrarily.
    return next(iter(codes)) if len(codes)==1 and codes <= countries.keys() else ''

def event_countries(event, assets, categories):
    matched=set(classify(event,assets,categories)['asset_ids'])
    return sorted({a.get('country_code') for a in assets if a['id'] in matched and a.get('country_code')})

class API:
    def query(self, query, variables=None):
        req=Request(os.environ['OPENCTI_URL'].rstrip('/')+'/graphql',
            data=json.dumps({'query':query,'variables':variables or {}}).encode(),
            headers={'Content-Type':'application/json','Authorization':'Bearer '+os.environ['OPENCTI_TOKEN']})
        with urlopen(req,timeout=45) as r: result=json.load(r)
        if result.get('errors'): raise RuntimeError('OpenCTI query rejected')
        return result['data']

    def items(self, field, fields, filters=None):
        cursor=None
        while True:
            result=self.query('query($f:FilterGroup,$after:ID){'+field+'(first:100,after:$after,filters:$f){edges{node{'+fields+'}}pageInfo{hasNextPage endCursor}}}',{'f':filters,'after':cursor})[field]
            yield from (edge['node'] for edge in result['edges'])
            if not result['pageInfo']['hasNextPage']: break
            cursor=result['pageInfo']['endCursor']

    def label(self, name):
        labels=list(self.items('labels','id value',group(rule('value',[name]))))
        exact=[x for x in labels if x['value']==name]
        if exact: return exact[0]['id']
        return self.query('mutation($i:LabelAddInput!){labelAdd(input:$i){id}}',{'i':{'value':name,'color':'#00b7ef'}})['labelAdd']['id']

def sync(db, api, countries):
    assets=list(db.asset_registry.find({}, {'_id':0})); cats=list(db.asset_categories.find({}, {'_id':0}))
    monitored=api.label('monitored-asset'); marker=api.label(MARKER)
    observables=list(api.items('stixCyberObservables','id entity_type observable_value objectLabel{id value}',group(rule('objectLabel',[monitored]))))
    by_value={o['observable_value'].lower().rstrip('.'):o for o in observables}
    for a in assets:
        o=by_value.get(a['value'])
        a['country_code']=owner_code(o.get('objectLabel',[]),countries) if o else ''
        db.asset_registry.update_one({'id':a['id']},{'$set':{'country_code':a['country_code']}})
    # Unseen newly registered assets become selectable in the native UI.
    for a in assets:
        if not a.get('active',True) or a['value'] in by_value: continue
        import ipaddress
        kind='Domain-Name' if a['kind']=='domain' else ('IPv4-Addr' if ipaddress.ip_address(a['value']).version==4 else 'IPv6-Addr')
        field={'Domain-Name':'DomainName','IPv4-Addr':'IPv4Addr','IPv6-Addr':'IPv6Addr'}[kind]
        api.query('mutation($type:String!,$value:String!,$labels:[String]){stixCyberObservableAdd(type:$type,objectLabel:$labels,'+field+':{value:$value}){id}}',{'type':kind,'value':a['value'],'labels':[monitored]})
    reports={}
    for report in api.items('reports','id objectMarking{id} objectLabel{value} externalReferences{edges{node{source_name external_id}}}'):
        if any(l['value'] in ('platform-test-data','notification-test') for l in report['objectLabel']): continue
        for ref in report['externalReferences']['edges']:
            if ref['node']['source_name']=='pipeline-event-id':reports[ref['node']['external_id']]=report
    locations={}
    for loc in api.items('locations','id name ... on Country{x_opencti_aliases}',group(rule('entity_type',['Country']))):
        for code in loc.get('x_opencti_aliases') or []:
            if code in countries:
                if code in locations and locations[code]['id']!=loc['id']: raise RuntimeError('Ambiguous country aliases')
                locations[code]=loc
    desired={}; missing=0
    for event in db.events.find({}, {'_id':0}):
        if any(x in event.get('tags',[]) for x in ('platform-test-data','notification-test')):continue
        codes=event_countries(event,assets,cats)
        report=reports.get(event['id'])
        if not report:
            missing+=bool(codes);continue
        for code in codes:
            # Use original ingestion time, not sync time, for history filters.
            stamp=event.get('ingested_at')
            if not stamp: continue
            desired[(event['id'],code)]=(report,stamp)
    made=removed=0
    for (eid,code),(report,stamp) in desired.items():
        key=eid+':'+code
        if db.geography_links.find_one({'_id':key}):continue
        if code not in locations:
            country=countries[code]
            locations[code]=api.query('mutation($i:CountryAddInput!){countryAdd(input:$i){id name}}',{'i':{'name':country['name'],'x_opencti_aliases':[code],'latitude':country['latitude'],'longitude':country['longitude']}})['countryAdd']
        country=locations[code]
        identity='relationship--'+str(uuid.uuid5(uuid.NAMESPACE_URL,'osint-owner-geography:'+key))
        rel=api.query('mutation($i:StixCoreRelationshipAddInput!){stixCoreRelationshipAdd(input:$i){id}}',{'i':{'stix_id':identity,'fromId':report['id'],'toId':country['id'],'relationship_type':'related-to','start_time':stamp,'stop_time':stamp,'objectLabel':[marker],'objectMarking':[x['id'] for x in report['objectMarking']],'description':'User-assigned country of a monitored asset owner. Not GeoIP or evidence of targeting. Managed by OSINT geography synchronization.'}})['stixCoreRelationshipAdd']
        db.geography_links.insert_one({'_id':key,'event_id':eid,'country_code':code,'report_id':report['id'],'country_id':country['id'],'relationship_id':rel['id']})
        made+=1
    for previous in db.geography_links.find({}):
        if (previous['event_id'],previous['country_code']) in desired:continue
        # Only ids created by this integration and recorded locally are touched.
        api.query('mutation($id:ID!){stixCoreRelationshipEdit(id:$id){delete}}',{'id':previous['relationship_id']})
        db.geography_links.delete_one({'_id':previous['_id']});removed+=1
    result={'assets':len(assets),'assigned':sum(bool(a['country_code']) for a in assets),'links':len(desired),'created':made,'removed':removed,'awaiting_report':missing,'at':datetime.now(timezone.utc).isoformat()}
    db.geography_status.update_one({'_id':'current'},{'$set':result, '$unset':{'error':''}},upsert=True)
    return result

if __name__=='__main__':
    from pymongo import MongoClient
    db=MongoClient(os.environ['MONGO_URI'],serverSelectionTimeoutMS=5000)[os.getenv('MONGO_DB','osint')]
    countries={c['code']:c for c in json.loads(Path('/app/geography/countries.json').read_text())}
    while True:
        try: print(json.dumps(sync(db,API(),countries)),flush=True)
        except Exception as exc:
            db.geography_status.update_one({'_id':'current'},{'$set':{'error':type(exc).__name__,'at':datetime.now(timezone.utc).isoformat()}},upsert=True)
            print('geography sync failed: '+type(exc).__name__,flush=True)
        time.sleep(60)
