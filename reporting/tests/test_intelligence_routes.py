import unittest
from unittest.mock import patch
import test_reporting as support
from test_intelligence import claim, connection, API, REASON
from intelligence import sync_claims
from intelligence_workspace import manifest, EMPTY


class IntelligenceRoutesTests(unittest.TestCase):
    setUp = support.ReportingTests.setUp
    tearDown = support.ReportingTests.tearDown
    post = support.ReportingTests.post
    login = support.ReportingTests.login

    def test_anonymous_access_and_csrf_are_guarded(self):
        self.assertEqual(self.client.get('/api/intelligence?start=2026-10-06&end=2026-10-06').status_code, 401)
        self.login()
        self.assertEqual(self.client.post('/api/intelligence/sync', json={}).status_code, 403)

    def test_review_and_export_scope_and_stale_form(self):
        self.login()
        sync_claims(self.db, API([connection([claim()])]))
        query = '?start=2026-10-06&end=2026-10-06&country=country-1&source=direct-source'
        self.assertEqual(self.client.get('/api/intelligence'+query).json['count'], 0)
        row=self.db.intelligence_claims.find_one({'_id':'rel-1'})
        with patch('intelligence_routes.refresh_workspace',return_value={'workspace_id':'test-map'}):
            result=self.post('intelligence/rel-1/review',{'status':'probable','reason':REASON,'source_digest':row['source_digest']})
        self.assertEqual(result.status_code,200)
        self.assertEqual(self.client.get('/api/intelligence'+query).json['count'],1)
        self.assertEqual(self.client.get('/api/intelligence'+query.replace('direct-source','unknown-source')).json['count'],0)
        self.assertEqual(self.post('intelligence/rel-1/review',{'status':'verified','reason':REASON,'source_digest':'stale'}).status_code,400)
        self.assertEqual(self.client.get('/api/intelligence/report.pdf'+query+'&status=unverified').status_code,400)
        with patch('intelligence_routes.make_intelligence_pdf',return_value=b'%PDF-synthetic') as pdf:
            result=self.client.get('/api/intelligence/report.pdf'+query)
        self.assertEqual(result.status_code,200)
        self.assertEqual(len(pdf.call_args.args[2]),1)

    def test_native_map_cannot_fall_back_to_all_unreviewed_relations(self):
        for ids in ([], ['reviewed-one']):
            m=manifest(ids)
            f=m['widgets']['map']['dataSelection'][0]['filters']['filters']
            selected=next(x['values'] for x in f if x['key']==['ids'])
            self.assertEqual(selected,ids or [EMPTY])

    def test_filter_options_are_available_before_running_a_search(self):
        self.login()
        sync_claims(self.db, API([connection([claim()])]))
        result=self.client.get('/api/intelligence/options')
        self.assertEqual(result.status_code,200)
        self.assertEqual(result.json['countries'],[{'id':'country-1','name':'Syria'}])
        self.assertEqual(result.json['sources'],[
            {'id':'direct-source','name':'Synthetic connector'},
            {'id':'report-source','name':'Synthetic researcher'},
        ])

    def test_review_saved_but_map_failure_is_visible_and_export_gate_current(self):
        self.login()
        sync_claims(self.db, API([connection([claim()])]))
        row=self.db.intelligence_claims.find_one({'_id':'rel-1'})
        with patch('intelligence_routes.refresh_workspace',side_effect=RuntimeError('offline')):
            result=self.post('intelligence/rel-1/review',{'status':'rejected','reason':REASON,'source_digest':row['source_digest']})
        self.assertEqual(result.status_code,200)
        self.assertIn('workspace_warning',result.json)
        self.assertTrue(self.db.intelligence_workspace.find_one({'_id':'current'})['stale'])
        self.assertEqual(self.db.intelligence_claims.find_one({'_id':'rel-1'})['status'],'rejected')
        self.assertEqual(self.client.get('/api/intelligence/report.pdf?start=2026-10-06&end=2026-10-06&status=accepted').status_code,400)
