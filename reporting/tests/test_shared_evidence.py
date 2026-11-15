from unittest.mock import patch
import unittest
import test_reporting as support


class SharedEvidenceTest(unittest.TestCase):
    setUp = support.ReportingTests.setUp
    tearDown = support.ReportingTests.tearDown
    post = support.ReportingTests.post
    login = support.ReportingTests.login
    seed = support.ReportingTests.seed
    def test_shared_evidence_keeps_a_reference_in_second_finding(self):
        self.login()
        self.seed()
        ref = self.evidence.save('test', 'shared', 'ev1', {'record': {'url': 'https://example.test', 'password': 'synthetic'}})
        second = self.db.events.find_one({'id': 'ev1'}, {'_id': 0})
        second.update(id='ev2', ingested_at='2026-09-27T13:00:00Z')
        second['meta'] = {'leakradar_id': 'source2', 'evidence_ref': ref}
        self.db.events.insert_one(second)
        with patch('reports.make_pdf', return_value=b'%PDF-test') as render:
            response = self.client.get('/api/report.pdf?start=2026-09-21&end=2026-09-28&category=all')
        self.assertEqual(response.status_code, 200)
        entries = render.call_args.args[3]
        self.assertEqual(sum(len(e['evidence']) for e in entries), 1)
        self.assertEqual(entries[1].get('evidence_shared_with'), [1])
