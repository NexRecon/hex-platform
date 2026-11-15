import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch
import mongomock
from mongomock.gridfs import enable_gridfs_integration
from platform_common.evidence import EvidenceStore
from leakradar.stealer_log import matching_evidence, credentials_matching
from server import create_app

enable_gridfs_integration()


class ReportingTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.db = mongomock.MongoClient().test
        self.key = Path(self.tmp.name)/'key'
        self.evidence = EvidenceStore(self.db, self.key, create=True)
        self.app = create_app(self.db, self.evidence, {'TESTING': True})
        self.client = self.app.test_client()
        self.env = patch.dict(os.environ, REPORT_ADMIN_EMAIL='admin@example.test', REPORT_ADMIN_PASSWORD='test-only-value')
        self.env.start()
        self.csrf = self.client.get('/api/session').json['csrf']

    def tearDown(self):
        self.env.stop()
        self.tmp.cleanup()

    def post(self, path, data):
        return self.client.post('/api/'+path, json=data, headers={'X-CSRF-Token': self.csrf})

    def login(self):
        result = self.post('login', {'email':'admin@example.test', 'password':'test-only-value'})
        self.assertEqual(result.status_code, 200)
        self.csrf = result.json['csrf']

    def seed(self):
        self.db.asset_categories.insert_many([{'id':'homs','name':'حمص','active':True}, {'id':'other','name':'قسم آخر','active':True}])
        self.db.asset_registry.insert_many([
            {'id':'a','kind':'domain','value':'example.test','category_ids':['homs'],'include_subdomains':True},
            {'id':'b','kind':'domain','value':'child.example.test','category_ids':['other']}])
        self.db.events.insert_one({'id':'ev1','source':'leakradar','title':'مثال تسريب تجريبي',
            'ingested_at':'2026-09-27T12:00:00Z','observables':[{'type':'domain','value':'example.test'}],
            'meta':{'leakradar_id':'source1'},'tags':[]})

    def test_login_csrf_and_anonymous_denial(self):
        self.assertEqual(self.client.get('/api/registry').status_code,401)
        self.assertEqual(self.client.post('/api/login',json={}).status_code,403)
        self.assertEqual(self.post('login', {'email':'x','password':'y'}).status_code,401)
        self.login()
        self.assertEqual(self.client.get('/api/registry').status_code,200)
        self.assertEqual(self.client.post('/api/assets',json={},headers={'X-CSRF-Token':self.csrf,'Origin':'https://evil.example'}).status_code,403)

    def test_rate_limit(self):
        for i in range(8): self.assertEqual(self.post('login',{}).status_code,401)
        self.assertEqual(self.post('login',{}).status_code,429)

    def test_encryption_dedup_key_loss(self):
        payload={'record':{'password':'synthetic-secret-only'}}
        eid=self.evidence.save('test','s','e',payload)
        self.assertEqual(eid,self.evidence.save('test','s','e',payload))
        self.assertEqual(self.evidence.read(eid),payload)
        self.assertNotIn(b'synthetic-secret-only',self.evidence.fs.get(eid).read())
        self.assertNotIn('synthetic-secret-only',str(self.db.evidence_index.find_one()))
        self.key.unlink()
        with self.assertRaises(RuntimeError): EvidenceStore(self.db,self.key,create=True)

    def test_parser_preserves_full_match_excludes_other_people(self):
        text='URL: https://example.test/a\nUSER: person\nPASS: synthetic\nTOKEN: kept-too\n\nURL: https://badexample.test\nPASS: unrelated\n'
        records=matching_evidence(text,'example.test')
        self.assertEqual(list(records),[0])
        self.assertIn('TOKEN: kept-too',records[0]['_text'])
        self.assertNotIn('unrelated',str(records))
        self.assertNotIn('synthetic',json.dumps(credentials_matching(text,'example.test')))

    def test_dynamic_category_move_and_hierarchy_cycle(self):
        self.login();self.seed()
        url='/api/events?start=2026-09-21&end=2026-09-28&category=homs'
        self.assertEqual(self.client.get(url).json['count'],1)
        r=self.post('assets',{'id':'a','kind':'domain','value':'example.test','category_ids':['other'],'include_subdomains':True})
        self.assertEqual(r.status_code,200)
        self.assertEqual(self.client.get(url).json['count'],0)
        self.assertEqual(self.post('categories',{'id':'homs','name':'حمص','parent_id':'homs'}).status_code,400)
        self.assertEqual(self.post('assets',{'kind':'ip','value':'999.1.2.3'}).status_code,400)

    def test_evidence_child_scope(self):
        self.login();self.seed()
        self.evidence.save('test','child','ev1',{'record':{'url':'https://child.example.test','password':'child-only'}})
        self.evidence.save('test','parent','ev1',{'record':{'url':'https://example.test','password':'parent-only'}})
        result=self.client.get('/api/events/ev1?category=homs').json
        self.assertEqual(len(result['evidence']),1)
        self.assertEqual(result['evidence'][0]['payload']['record']['password'],'parent-only')

    def test_reread_explicitly_free_and_persisted(self):
        self.login();self.seed()
        self.db.events.update_one({'id':'ev1'},{'$set':{'meta.container_id':1,'meta.entry_path':'file','meta.seq':0,'meta.monitored_value':'example.test'}})
        with patch.dict(os.environ,LEAKRADAR_TOKEN='dummy'), patch('leakradar.client.LeakRadarClient') as Client:
            Client.return_value.raw_part.return_value={'text':'URL: https://example.test\nUSER: demo\nPASS: example-only'}
            Client.return_value.points_spent=0
            response=self.post('events/ev1/reread',{})
            self.assertEqual(response.status_code,200)
            Client.return_value.raw_part.assert_called_once_with(1,'file',0,approved=False)
        self.assertEqual(self.db.evidence_index.count_documents({}),1)

    def test_period_evidence_arrival_and_review(self):
        self.login();self.seed()
        self.evidence.save('test','s','ev1',{'record':{'url':'https://example.test','password':'synthetic'}})
        self.db.evidence_index.update_many({}, {'$set':{'available_at':'2026-10-05T12:00:00Z'}})
        self.assertEqual(self.client.get('/api/events?start=2026-10-05&end=2026-10-05&category=homs').json['count'],1)
        self.assertEqual(self.client.get('/api/events?start=2026-10-07&end=2026-10-05').status_code,400)
        self.assertEqual(self.post('events/ev1/review',{'validation':'confirmed','remediation':'working','notes':'تم التواصل مع الفريق'}).status_code,200)
        self.assertEqual(self.client.get('/api/events/ev1').json['review']['validation'],'confirmed')

    def test_pdf_full_content_and_multiple_pages(self):
        self.login();self.seed()
        self.evidence.save('test','s','ev1',{'record':{'url':'https://example.test','_text':'USER: example-only\nPASS: synthetic-secret\n'+('تفاصيل تجريبية كاملة للمراجعة\n'*60)}})
        # The font the repo ships, not a Windows system path: pinned to
        # C:/Windows/Fonts the test passed only on the author's desktop and
        # failed in the container the service actually runs in.
        font = Path(__file__).resolve().parent.parent/'fonts'/'tahoma.ttf'
        with patch.dict(os.environ, REPORT_FONT=str(font)):
            response=self.client.get('/api/report.pdf?start=2026-09-21&end=2026-09-28&category=homs')
        self.assertEqual(response.status_code,200)
        import fitz
        pdf=fitz.open(stream=response.data,filetype='pdf')
        text=''.join(p.get_text() for p in pdf)
        # Page count was the old proxy for "long content is not truncated",
        # and it was asserting >=3. The report layout got denser - one line
        # per field instead of two - so the same content now lands on two
        # pages. A page count is not the property worth guarding; the content
        # being complete is, so that is asserted directly: the secret, and
        # every one of the 60 repeated detail lines.
        self.assertGreaterEqual(len(pdf),2)
        self.assertIn('synthetic-secret',text)
        self.assertGreaterEqual(text.count('تفاصيل تجريبية كاملة للمراجعة'),60,
                                'the long evidence body was truncated')
        out=Path(__file__).resolve().parents[2]/'test-artifacts'
        out.mkdir(exist_ok=True)
        (out/'synthetic-province.pdf').write_bytes(response.data)
        for i,page in enumerate(pdf): page.get_pixmap(matrix=fitz.Matrix(1.3,1.3)).save(str(out/f'page-{i+1}.png'))

    def test_approval_persists_before_safe_publish_and_fails_closed(self):
        from leakradar.approval_watcher import ApprovalWatcher, SpendLedger
        sent=[]
        watcher=ApprovalWatcher(None,None,None,lambda m:sent.append(m) or True,
            SpendLedger(str(Path(self.tmp.name)/'ledger.json')), logger=lambda *a,**k:None,
            evidence_store=self.evidence)
        watcher._feed_back_raw({'text':'URL: https://example.test\nUSER: demo\nPASS: never-on-queue'},
                              {'id':'ev','meta':{'monitored_value':'example.test'}},'source')
        self.assertEqual(len(sent),1)
        self.assertNotIn('never-on-queue',json.dumps(sent))
        self.assertIn('never-on-queue',str(self.evidence.read(sent[0]['evidence_ref'])))
        sent.clear()
        with patch.object(self.evidence,'save',side_effect=RuntimeError('offline')):
            with self.assertRaises(RuntimeError):
                watcher._feed_back_raw({'text':'URL: https://example.test\nPASS: secret'},
                    {'id':'ev','meta':{'monitored_value':'example.test'}},'source')
        self.assertEqual(sent,[])


class AssetSourceIsSingleTests(unittest.TestCase):
    """The registry must follow the monitored list with no human step.

    THE DRIFT THIS CLOSES
    ---------------------
    Two references described the same estate, and only one kept itself current:

        risk scoring   -> config/assets*.json, refreshed hourly by the collector
                          straight from the LeakRadar monitors
        classification -> asset_registry, refreshed only when someone clicked
                          "جلب الأصول المراقبة الحالية"

    Between adding a monitor and remembering to click, a leak for that asset
    scored correctly as ours and came out `province:unclassified`: in the risk
    queue, missing from the province report, nothing logged. Same class of drift
    the project already fixed once at the LeakRadar layer.
    """

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.config = Path(self.tmp.name)/'config'
        self.config.mkdir()
        self.db = mongomock.MongoClient().test
        self.key = Path(self.tmp.name)/'key'
        self.evidence = EvidenceStore(self.db, self.key, create=True)
        self.env = patch.dict(os.environ, ASSETS_CONFIG_DIR=str(self.config),
                              REPORT_ADMIN_EMAIL='admin@example.test',
                              REPORT_ADMIN_PASSWORD='test-only-value')
        self.env.start()

    def tearDown(self):
        self.env.stop()
        self.tmp.cleanup()

    def write(self, name, **buckets):
        (self.config/name).write_text(json.dumps(buckets), encoding='utf-8')

    def app(self, **config):
        return create_app(self.db, self.evidence, {'TESTING': True, **config})

    def values(self, **query):
        return sorted(r['kind']+':'+r['value'] for r in
                      self.db.asset_registry.find(query, {'_id': 0, 'kind': 1, 'value': 1}))

    def test_a_new_monitor_reaches_the_registry_without_anyone_clicking(self):
        self.write('assets.leakradar.json', domains=['syriantec.test'], ips=['192.0.2.7'])
        self.app()
        self.assertEqual(self.values(active=True), ['domain:syriantec.test', 'ip:192.0.2.7'])

    def test_a_restart_picks_up_an_asset_added_since(self):
        self.write('assets.leakradar.json', ips=['192.0.2.7'])
        self.app()
        self.write('assets.leakradar.json', ips=['192.0.2.7', '192.0.2.8'])
        self.app()
        self.assertIn('ip:192.0.2.8', self.values(active=True))

    def test_every_assets_file_counts_not_only_the_generated_one(self):
        # The hand-maintained assets.json sits beside the generated one and the
        # RiskEngine merges both; the registry has to see the same union.
        self.write('assets.leakradar.json', ips=['192.0.2.7'])
        self.write('assets.json', domains=['hand.test'])
        self.app()
        self.assertEqual(self.values(active=True), ['domain:hand.test', 'ip:192.0.2.7'])

    def test_a_removed_monitor_is_retired_not_deleted(self):
        # Deleting would throw away the classification work, and re-adding the
        # monitor later would return as an unclassified stranger.
        self.write('assets.leakradar.json', ips=['192.0.2.7', '192.0.2.8'])
        self.app()
        self.db.asset_registry.update_one({'value': '192.0.2.8'},
                                          {'$set': {'category_ids': ['homs'], 'country_code': 'SY'}})
        self.write('assets.leakradar.json', ips=['192.0.2.7'])
        self.app()
        gone = self.db.asset_registry.find_one({'value': '192.0.2.8'}, {'_id': 0})
        self.assertIsNotNone(gone, 'the row was deleted instead of retired')
        self.assertFalse(gone['active'])
        self.assertEqual(gone['category_ids'], ['homs'])
        self.assertEqual(gone['country_code'], 'SY')

    def test_a_retired_asset_comes_back_with_its_classification(self):
        self.write('assets.leakradar.json', ips=['192.0.2.8'])
        self.app()
        self.db.asset_registry.update_one({'value': '192.0.2.8'}, {'$set': {'category_ids': ['homs']}})
        self.write('assets.leakradar.json', ips=[])
        self.app()
        self.write('assets.leakradar.json', ips=['192.0.2.8'])
        self.app()
        row = self.db.asset_registry.find_one({'value': '192.0.2.8'}, {'_id': 0})
        self.assertTrue(row['active'])
        self.assertEqual(row['category_ids'], ['homs'], 'reviving lost the classification')

    def test_an_asset_a_human_added_by_hand_is_never_retired(self):
        # Only values that CAME from the files are managed by the sync. Something
        # typed into the console stays, or the sync would quietly delete the
        # operator's own work on every restart.
        self.db.asset_registry.insert_one({'id': 'manual', 'kind': 'domain', 'value': 'typed.test',
                                           'category_ids': [], 'active': True})
        self.write('assets.leakradar.json', ips=['192.0.2.7'])
        self.app()
        self.assertTrue(self.db.asset_registry.find_one({'value': 'typed.test'})['active'])

    def test_an_unreadable_file_is_reported_and_retires_nothing(self):
        # A file that cannot be parsed is an estate we are NOT covering. Treating
        # it as an empty list would retire every asset it holds.
        self.write('assets.leakradar.json', ips=['192.0.2.7'])
        self.app()
        (self.config/'assets.leakradar.json').write_text('{ broken', encoding='utf-8')
        app = self.app()
        report = app.sync_assets()
        self.assertTrue(report['problems'])
        self.assertEqual(report['retired'], 0, 'a parse error retired a live asset')
        self.assertTrue(self.db.asset_registry.find_one({'value': '192.0.2.7'})['active'])

    def test_the_drift_endpoint_sees_a_registry_that_fell_behind(self):
        self.write('assets.leakradar.json', ips=['192.0.2.7'])
        app = self.app(SKIP_STARTUP_SYNC=True)
        client = app.test_client()
        csrf = client.get('/api/session').json['csrf']
        client.post('/api/login', json={'email': 'admin@example.test', 'password': 'test-only-value'},
                    headers={'X-CSRF-Token': csrf})
        drift = client.get('/api/assets-drift').json
        self.assertFalse(drift['agreed'])
        self.assertEqual(drift['missing_from_registry'], ['ip:192.0.2.7'])
        app.sync_assets()
        self.assertTrue(client.get('/api/assets-drift').json['agreed'])

    def test_the_startup_sync_can_be_skipped_for_tests(self):
        self.write('assets.leakradar.json', ips=['192.0.2.7'])
        self.app(SKIP_STARTUP_SYNC=True)
        self.assertEqual(self.values(), [])


if __name__=='__main__': unittest.main()
