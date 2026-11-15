import unittest
from unittest.mock import patch
import test_reporting as support
from test_intelligence import claim, connection, API
from intelligence import sync_claims
from intelligence_pdf import relevant_to_us
from asset_report import build_asset_view


class ReadinessRoutesTests(unittest.TestCase):
    setUp = support.ReportingTests.setUp
    tearDown = support.ReportingTests.tearDown
    post = support.ReportingTests.post
    login = support.ReportingTests.login
    seed = support.ReportingTests.seed

    def test_category_scope_and_unmatched_agree_between_screen_and_exports(self):
        self.login(); self.seed()
        self.db.events.insert_one({'id':'outside','source':'synthetic','title':'Unassigned',
            'ingested_at':'2026-09-27T12:00:00Z','observables':[], 'meta':{},'tags':[]})
        for category, expected in [('homs', {'ev1'}), ('all', {'ev1','outside'}), ('unclassified', {'outside'})]:
            query='?start=2026-09-21&end=2026-09-28&category='+category
            with self.subTest(category=category):
                actual={e['id'] for e in self.client.get('/api/events'+query).json['events']}
                self.assertEqual(actual,expected)
                with patch('reports.make_pdf',return_value=b'%PDF-test') as pdf:
                    self.assertEqual(self.client.get('/api/report.pdf'+query).status_code,200)
                    self.assertEqual({e['event']['id'] for e in pdf.call_args.args[3]},expected)
                with patch('asset_report.make_asset_pdf',return_value=b'%PDF-test') as pdf:
                    self.assertEqual(self.client.get('/api/asset-report.pdf'+query).status_code,200)
                    self.assertEqual({e['event']['id'] for e in pdf.call_args.args[2]},expected)

    def test_asset_export_retains_shared_content_in_each_context(self):
        self.login(); self.seed()
        ref=self.evidence.save('test','shared','ev1',{'record':{'url':'https://example.test','password':'synthetic'}})
        row=self.db.events.find_one({'id':'ev1'},{'_id':0})
        row.update(id='ev2',meta={'leakradar_id':'source2','evidence_ref':ref})
        self.db.events.insert_one(row)
        with patch('asset_report.make_asset_pdf',return_value=b'%PDF-test') as pdf:
            self.client.get('/api/asset-report.pdf?start=2026-09-21&end=2026-09-28&category=all')
        self.assertEqual([len(e['evidence']) for e in pdf.call_args.args[2]],[1,1])

    def test_owned_countries_use_active_registry(self):
        self.login(); self.seed()
        self.db.asset_registry.update_one({'id':'a'},{'$set':{'country_code':'SYR','active':True}})
        self.db.asset_registry.update_one({'id':'b'},{'$set':{'country_code':'USA','active':False}})
        sync_claims(self.db,API([connection([claim()])]))
        with patch('intelligence_routes.make_intelligence_pdf',return_value=b'%PDF-test') as pdf:
            response=self.client.get('/api/intelligence/report.pdf?start=2026-10-06&end=2026-10-06&status=unverified')
        self.assertEqual(response.status_code,200)
        self.assertIn('SYR',pdf.call_args.kwargs['our_countries'])
        self.assertIn('Syrian Arab Republic',pdf.call_args.kwargs['our_countries'])
        self.assertNotIn('USA',pdf.call_args.kwargs['our_countries'])

    def test_country_alias_matching_is_case_insensitive(self):
        self.assertTrue(relevant_to_us({'country':{'name':'Syrian Arab Republic','aliases':['syr']}},['SYR']))

    def test_zero_block_is_distinct_from_absent_block(self):
        self.login(); self.seed()
        self.db.events.update_one({'id':'ev1'},{'$set':{'meta.seq':0}})
        row=self.db.events.find_one({'id':'ev1'},{'_id':0})
        row.update(id='ev2'); row['meta'].pop('seq')
        self.db.events.insert_one(row)
        result=self.client.get('/api/events?start=2026-09-21&end=2026-09-28&category=all')
        self.assertEqual(result.json['count'],2)

    def test_evidence_credentials_are_attributed_to_their_own_asset(self):
        self.login(); self.seed()
        self.evidence.save('test','parent','ev1',{'record':{'url':'https://example.test','username':'parent-account','password':'synthetic'}})
        self.evidence.save('test','child','ev1',{'record':{'url':'https://child.example.test','username':'child-account','password':'synthetic'}})
        for category, expected in [('homs',{'example.test':['parent-account']}),('all',{'example.test':['parent-account'],'child.example.test':['child-account']})]:
            with self.subTest(category=category),patch('asset_report.make_asset_pdf',return_value=b'%PDF-test') as pdf:
                self.client.get('/api/asset-report.pdf?start=2026-09-21&end=2026-09-28&category='+category)
                view=build_asset_view(pdf.call_args.args[2])
                self.assertEqual({a['asset']:[f['username'] for f in a['credentials']] for a in view['assets']},expected)
