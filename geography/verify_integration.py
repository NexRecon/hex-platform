"""Disposable native OpenCTI and isolated MongoDB fixtures; no real asset changes."""
import json, os, sys, uuid
from pathlib import Path
from pymongo import MongoClient
from geography.sync import API,sync,group,rule
api=API(); client=MongoClient(os.environ['MONGO_URI'])
statefile=Path('/tmp/osint-geography-fixture.json')
countries={x['code']:x for x in json.loads(Path('/app/geography/countries.json').read_text())}
mode=sys.argv[1]
if mode=='prepare':
    assert not statefile.exists(), 'Clean previous fixture first'
    state={'database':'osint_geography_selftest_'+uuid.uuid4().hex,'reports':[],'references':[],'observable':None}
    statefile.write_text(json.dumps(state))
    db=client[state['database']]
    monitored=api.label('monitored-asset')
    obs=api.query('mutation($labels:[String]){stixCyberObservableAdd(type:"IPv4-Addr",objectLabel:$labels,IPv4Addr:{value:"192.0.2.249"}){id}}',{'labels':[monitored]})['stixCyberObservableAdd']
    state['observable']=obs['id'];statefile.write_text(json.dumps(state))
    db.asset_registry.insert_one({'id':'synthetic-asset','kind':'ip','value':'192.0.2.249','active':True,'category_ids':[]})
    for source,stamp in [('leakradar','2026-09-28T10:00:00Z'),('paste','2026-09-29T10:00:00Z')]:
        eid=str(uuid.uuid4())
        ref=api.query('mutation($i:ExternalReferenceAddInput!){externalReferenceAdd(input:$i){id}}',{'i':{'source_name':'pipeline-event-id','external_id':eid}})['externalReferenceAdd']
        state['references'].append(ref['id']);statefile.write_text(json.dumps(state))
        report=api.query('mutation($i:ReportAddInput!){reportAdd(input:$i){id}}',{'i':{'name':'اختبار خريطة اصطناعي — '+source,'published':stamp,'description':'Synthetic verification only; no real leak. Reserved test IP 192.0.2.249.','report_types':['test'],'externalReferences':[ref['id']]}})['reportAdd']
        state['reports'].append(report['id']);statefile.write_text(json.dumps(state))
        db.events.insert_one({'id':eid,'source':source,'ingested_at':stamp,'observables':[{'type':'ipv4','value':'192.0.2.249'}]})
    print('Fixture prepared: reserved IP 192.0.2.249, two synthetic sources in isolated database')
else:
    state=json.loads(statefile.read_text());db=client[state['database']]
    if mode=='sync':
        result=sync(db,api,countries);print(json.dumps(result))
        again=sync(db,api,countries);assert again['created']==0;print('Idempotent second pass: passed')
        if result['links']:
            marker=api.label('osint-owner-geography')
            for day,expected in [('2026-09-28',1),('2026-09-29',1),('2026-09-30',0)]:
                filters=group(rule('objectLabel',[marker]),rule('fromId',state['reports']),rule('start_time',[day+'T00:00:00Z'],'gte'),rule('start_time',[day+'T23:59:59Z'],'lte'))
                found=list(api.items('stixCoreRelationships','id',filters));assert len(found)==expected,(day,len(found))
            print('Real OpenCTI date filters: 1 / 1 / 0 passed')
    elif mode=='cleanup':
        for link in db.geography_links.find({}):api.query('mutation($id:ID!){stixCoreRelationshipEdit(id:$id){delete}}',{'id':link['relationship_id']})
        for rid in state['reports']:api.query('mutation($id:ID!){reportEdit(id:$id){delete(purgeElements:false)}}',{'id':rid})
        if state['observable']:api.query('mutation($id:ID!){stixCyberObservableEdit(id:$id){delete}}',{'id':state['observable']})
        for rid in state['references']:api.query('mutation($id:ID!){externalReferenceEdit(id:$id){delete}}',{'id':rid})
        assert state['database'].startswith('osint_geography_selftest_')
        client.drop_database(state['database']);statefile.unlink()
        print('All recorded synthetic objects and isolated database cleaned')
