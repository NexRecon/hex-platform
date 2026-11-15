"""Create a native, private multi-source geography dashboard; preserve existing edits."""
import base64,json,os
from pycti import OpenCTIApiClient
from leakradar_workspace import rule,group,exact

NAME='OSINT - Countries and reports'

def manifest(marker, asset_match, test_labels):
    widgets={}
    def add(key,kind,title,perspective,filters,layout,date='created_at',attribute='entity_type',extra=None):
        widgets[key]={'id':key,'type':kind,'perspective':perspective,'parameters':{'title':title,**(extra or {})},
            'layout':{'i':key,**dict(zip(('x','y','w','h'),layout))},'dataSelection':[{'label':'','attribute':attribute,'date_attribute':date,'perspective':perspective,'isTo':True,'number':250,'centerLat':25,'centerLng':20,'zoom':2,'filters':filters,'dynamicFrom':group(),'dynamicTo':group()}]}
    reports=group(rule('entity_type',['Report']),rule('objectLabel',[asset_match]),*[rule('objectLabel',[x],'not_eq') for x in test_labels])
    geography=group(rule('relationship_type',['related-to']),rule('fromTypes',['Report']),rule('toTypes',['Country']),rule('objectLabel',[marker]))
    add('instructions','text','','raw',group(),(0,0,12,2),extra={'content':'## خريطة الدول وتقارير الأصول\nاضغط **دول الأصول** لتحديد دولة الجهة المالكة، ثم اضغط أي دولة على الخريطة لعرض تقاريرها وتحديد الفترة. غير المصنف يبقى بلا دولة. الربط **مرتبط بـ** وليس إثبات استهداف.\n[التصنيفات والتقرير الأسبوعي بالمحتوى الكامل](http://127.0.0.1:8090/) — [لوحة LeakRadar](http://127.0.0.1:8080/dashboard/workspaces/dashboards/c44fef38-eb6d-4700-bf1a-3607eaa13d60)'})
    add('report-count','number','تقارير الأصول في الفترة','entities',reports,(0,2,4,2))
    add('geo-count','number','روابط التقارير بدول الأصول — قد يرتبط تقرير بعدة دول','relationships',geography,(4,2,4,2),date='start_time')
    add('map','map','دول الجهات المالكة — اضغط الدولة لفتح التقارير','relationships',geography,(0,4,8,7),date='start_time',attribute='internal_id',extra={'osint_geo':True})
    add('countries','distribution-list','عدد التقارير بحسب الدولة','relationships',geography,(8,4,4,7),date='start_time',attribute='internal_id')
    add('reports','list','تقارير الأصول من جميع المصادر','entities',reports,(0,11,12,6))
    widgets['instructions']['perspective']=None
    return {'widgets':widgets,'config':{}}

if __name__=='__main__':
    api=OpenCTIApiClient(os.environ['OPENCTI_URL'],os.environ['OPENCTI_TOKEN'],log_level='error')
    def label(name):
        found=exact(api.label.list(search=name,first=100),'value',name)
        return (found or api.label.create(value=name,color='#00b7ef'))['id']
    marker=label('osint-owner-geography'); asset=label('asset-match')
    tests=[label('platform-test-data'),label('notification-test')]
    workspaces=api.query('query{workspaces(first:100){edges{node{id name manifest}}}}')['data']['workspaces']['edges']
    existing=exact([x['node'] for x in workspaces],'name',NAME)
    if not existing:
        existing=api.query('mutation($i:WorkspaceAddInput!){workspaceAdd(input:$i){id name manifest}}',{'i':{'type':'dashboard','name':NAME,'description':'User-assigned country ownership, multi-source reports, native map clicks and dates. Not inferred targeting.'}})['data']['workspaceAdd']
    if not existing.get('manifest'):
        encoded=base64.b64encode(json.dumps(manifest(marker,asset,tests),ensure_ascii=False).encode()).decode()
        api.query('mutation($id:ID!,$i:[EditInput!]!){workspaceFieldPatch(id:$id,input:$i){id}}',{'id':existing['id'],'i':[{'key':'manifest','value':[encoded]}]})
    print('GEOGRAPHY_DASHBOARD',existing['id'])
