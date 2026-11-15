import copy
import sys
import unittest
from pathlib import Path
from unittest.mock import patch

import mongomock

_root = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(_root if (_root / 'intelligence.py').exists() else _root / 'reporting'))
import intelligence as intel
import intelligence_pdf
import report_layout


def connection(nodes, more=False, cursor=None):
    return {'edges': [{'node': n} for n in nodes],
            'pageInfo': {'hasNextPage': more, 'endCursor': cursor}}


def claim(identity='rel-1', url='https://example.org/evidence'):
    return {
        'id': identity, 'relationship_type': 'targets', 'created_at': '2026-10-05T21:00:00Z',
        'created': '2025-01-01T00:00:00Z', 'modified': '2026-10-05T00:00:00Z',
        'start_time': '2020-01-01T00:00:00Z', 'stop_time': None,
        'confidence': 100, 'description': 'The source explicitly names this country.',
        'createdBy': {'id': 'direct-source', 'name': 'Synthetic connector'},
        'from': {'id': 'malware-1', 'entity_type': 'Malware', 'representative': {'main': 'Test malware'}},
        'to': {'id': 'country-1', 'name': 'Syria', 'entity_type': 'Country', 'x_opencti_aliases': ['SY']},
        'externalReferences': connection([]),
        'reports': connection([{
            'id': 'report-1', 'name': 'Synthetic source report', 'published': '2025-01-02T00:00:00Z',
            'created_at': '2026-10-05T00:00:00Z', 'created': '2025-01-01T00:00:00Z',
            'modified': '2026-10-05T00:00:00Z', 'description': 'Country-specific evidence.',
            'createdBy': {'id': 'report-source', 'name': 'Synthetic researcher'}, 'confidence': 100,
            'externalReferences': connection([{'id': 'reference-1', 'url': url, 'source_name': 'research'}] if url else []),
        }]),
    }


class API:
    def __init__(self, pages):
        self.pages, self.calls = copy.deepcopy(pages), []

    def query(self, query, variables):
        self.calls.append(variables)
        page = self.pages[len(self.calls) - 1]
        if isinstance(page, Exception):
            raise page
        return {'stixCoreRelationships': page}


REASON = 'Reviewed original source and explicit country targeting evidence.'


class IntelligenceTests(unittest.TestCase):
    def setUp(self):
        self.db = mongomock.MongoClient().test

    def sync(self, *nodes):
        return intel.sync_claims(self.db, API([connection(list(nodes))]))

    def accepted(self):
        return intel.list_claims(self.db, '2026-10-06', '2026-10-06')

    def test_full_pagination_and_parent_evidence_never_auto_verify(self):
        api = API([connection([claim()], True, 'next'), connection([claim('rel-2')])])
        counts = intel.sync_claims(self.db, api)
        self.assertEqual(counts['total'], 2)
        self.assertEqual(api.calls[1]['after'], 'next')
        stored = self.db.intelligence_claims.find_one({'_id': 'rel-1'})
        self.assertEqual(stored['status'], 'unverified')
        self.assertEqual(stored['evidence_urls'], ['https://example.org/evidence'])
        self.assertEqual(stored['reports'][0]['author']['id'], 'report-source')
        self.assertEqual(self.accepted(), [])

    def test_review_preserved_when_evidence_unchanged(self):
        self.sync(claim())
        review = intel.save_review(self.db, 'rel-1', 'probable', REASON)
        self.assertEqual(len(self.accepted()), 1)
        self.assertEqual(self.sync(claim())['unchanged'], 1)
        self.assertEqual(self.accepted()[0]['review'], review['review'])

    def test_changed_report_evidence_invalidates_review_keeps_history(self):
        self.sync(claim())
        intel.save_review(self.db, 'rel-1', 'verified', REASON)
        changed = claim(url='https://example.org/corrected-evidence')
        self.assertEqual(self.sync(changed)['invalidated'], 1)
        stored = self.db.intelligence_claims.find_one({'_id': 'rel-1'})
        self.assertEqual(stored['status'], 'unverified')
        self.assertEqual(stored['review_history'][0]['status'], 'verified')
        self.assertEqual(self.accepted(), [])

    def test_modified_timestamps_do_not_invalidate_review(self):
        self.sync(claim())
        intel.save_review(self.db, 'rel-1', 'verified', REASON)
        changed = claim()
        changed['modified'] = '2026-10-06T00:00:00Z'
        changed['reports']['edges'][0]['node']['modified'] = changed['modified']
        self.assertEqual(self.sync(changed)['unchanged'], 1)
        self.assertEqual(len(self.accepted()), 1)

    def test_substantive_source_changes_affect_digest(self):
        base = claim()
        for kind in ('description', 'confidence', 'country', 'actor', 'report_description', 'report_published'):
            changed = copy.deepcopy(base)
            if kind == 'country': changed['to']['name'] = 'Other country'
            elif kind == 'actor': changed['from']['representative']['main'] = 'Other actor'
            elif kind == 'report_description': changed['reports']['edges'][0]['node']['description'] = 'Correction'
            elif kind == 'report_published': changed['reports']['edges'][0]['node']['published'] = '2026-01-01T00:00:00Z'
            else: changed[kind] = 50 if kind == 'confidence' else 'Correction'
            self.assertNotEqual(intel._normalize(base)['source_digest'], intel._normalize(changed)['source_digest'], kind)

    def test_snapshot_failure_has_no_partial_database_writes(self):
        self.sync(claim())
        before = list(self.db.intelligence_claims.find())
        api = API([connection([claim('new')], True, 'next'), RuntimeError('Upstream unavailable')])
        with self.assertRaisesRegex(RuntimeError, 'Upstream unavailable'):
            intel.sync_claims(self.db, api)
        self.assertEqual(list(self.db.intelligence_claims.find()), before)

    def test_bad_pagination_fails_without_writes(self):
        for pages in ([connection([claim()], True, None)],
                      [connection([claim()], True, 'same'), connection([claim('rel-2')], True, 'same')],
                      [connection([claim()], True, 'next'), connection([claim()])]):
            with self.assertRaises(RuntimeError):
                intel.sync_claims(self.db, API(pages))
            self.assertEqual(self.db.intelligence_claims.count_documents({}), 0)

    def test_nested_cap_fails_without_writes(self):
        node = claim()
        node['reports']['pageInfo']['hasNextPage'] = True
        with self.assertRaisesRegex(RuntimeError, 'cap'):
            self.sync(node)
        with patch.object(intel, 'NESTED_CAP', 1):
            with self.assertRaisesRegex(RuntimeError, 'cap'):
                self.sync(claim())
        self.assertEqual(self.db.intelligence_claims.count_documents({}), 0)

    def test_bad_ingestion_timestamp_fails_closed(self):
        for timestamp in (None, 'not-a-date', '2026-10-06T00:00:00'):
            node = claim(); node['created_at'] = timestamp
            with self.assertRaises(ValueError): self.sync(node)
        self.assertEqual(self.db.intelligence_claims.count_documents({}), 0)

    def test_period_is_damascus_ingestion_not_source_event(self):
        self.sync(claim())
        intel.save_review(self.db, 'rel-1', 'verified', REASON)
        self.assertEqual(intel.list_claims(self.db, '2026-10-05', '2026-10-05'), [])
        self.assertEqual(len(self.accepted()), 1)
        self.assertEqual(intel.list_claims(self.db, '2020-01-01', '2020-01-01'), [])
        self.assertEqual(intel.period_bounds('2026-10-06', '2026-10-06'),
                         ('2026-10-05T21:00:00+00:00', '2026-10-06T21:00:00+00:00'))

    def test_inclusive_366_day_limit(self):
        intel.period_bounds('2024-01-01', '2024-12-31')
        for start, end in [('2024-01-01', '2025-01-01'), ('2026-10-07', '2026-10-06'), ('wrong', '2026-10-06')]:
            with self.assertRaises(ValueError): intel.period_bounds(start, end)

    def test_source_filter_matches_direct_and_report_authors_with_country(self):
        self.sync(claim()); intel.save_review(self.db, 'rel-1', 'probable', REASON)
        for source in ('direct-source', 'report-source'):
            self.assertEqual(len(intel.list_claims(self.db, '2026-10-06', '2026-10-06', 'country-1', source=source)), 1)
            self.assertEqual(len(intel.list_claims(self.db, '2026-10-06', '2026-10-06', 'SY', source=source)), 1)
        self.assertEqual(intel.list_claims(self.db, '2026-10-06', '2026-10-06', source='Synthetic researcher'), [])
        self.assertEqual(intel.list_claims(self.db, '2026-10-06', '2026-10-06', 'other', source='report-source'), [])

    def test_accepted_requires_reason_evidence_and_active_claim(self):
        self.sync(claim(url=None))
        for status in ('verified', 'probable'):
            with self.assertRaisesRegex(ValueError, 'URL'): intel.save_review(self.db, 'rel-1', status, REASON)
        with self.assertRaisesRegex(ValueError, 'reason'): intel.save_review(self.db, 'rel-1', 'rejected', 'no')
        intel.save_review(self.db, 'rel-1', 'rejected', REASON)
        self.assertEqual(self.accepted(), [])
        self.sync()
        with self.assertRaisesRegex(ValueError, 'Active'): intel.save_review(self.db, 'rel-1', 'unverified', REASON)

    def test_removed_claim_deactivated_without_deleting_review(self):
        self.sync(claim()); intel.save_review(self.db, 'rel-1', 'verified', REASON)
        self.assertEqual(self.sync()['deactivated'], 1)
        record = self.db.intelligence_claims.find_one({'_id': 'rel-1'})
        self.assertFalse(record['active'])
        self.assertEqual(record['review']['status'], 'verified')
        self.assertEqual(self.accepted(), [])

    def test_stale_review_or_revoked_claim_cannot_be_exported(self):
        self.sync(claim()); intel.save_review(self.db, 'rel-1', 'verified', REASON)
        self.db.intelligence_claims.update_one({'_id': 'rel-1'}, {'$set': {'review.source_digest': 'stale'}})
        self.assertEqual(self.accepted(), [])
        self.assertEqual(intel.list_claims(self.db, '2026-10-06', '2026-10-06', status='all')[0]['status'], 'unverified')
        node = claim(); node['revoked'] = True
        self.sync(node)
        with self.assertRaisesRegex(ValueError, 'revoked'): intel.save_review(self.db, 'rel-1', 'verified', REASON)

    def test_unsafe_urls_not_evidence(self):
        for url in ('javascript:alert(1)', 'file:///etc/passwd', 'https://u:secret@example.org', 'https://bad host'):
            self.sync(claim(url=url))
            with self.assertRaisesRegex(ValueError, 'URL'): intel.save_review(self.db, 'rel-1', 'verified', REASON)

    def test_accepted_manifest_has_no_period_restriction_and_fails_closed(self):
        old = claim('old'); old['created_at'] = '2018-01-01T00:00:00Z'
        self.sync(claim(), old)
        for identity in ('rel-1', 'old'):
            intel.save_review(self.db, identity, 'probable', REASON)
        self.assertEqual(intel.accepted_claim_ids(self.db), ['old', 'rel-1'])
        self.db.intelligence_claims.update_one({'_id': 'old'}, {'$set': {'review.source_digest': 'stale'}})
        self.assertEqual(intel.accepted_claim_ids(self.db), ['rel-1'])
        self.db.intelligence_claims.update_one({'_id': 'rel-1'}, {'$set': {'revoked': True}})
        self.assertEqual(intel.accepted_claim_ids(self.db), [])

    def test_stale_browser_review_digest_is_rejected(self):
        self.sync(claim())
        digest = self.db.intelligence_claims.find_one({'_id': 'rel-1'})['source_digest']
        self.sync(claim(url='https://example.org/changed'))
        with self.assertRaisesRegex(ValueError, 'Evidence changed'):
            intel.save_review(self.db, 'rel-1', 'verified', REASON, expected_digest=digest)
        self.assertEqual(intel.accepted_claim_ids(self.db), [])
        current = self.db.intelligence_claims.find_one({'_id': 'rel-1'})['source_digest']
        intel.save_review(self.db, 'rel-1', 'verified', REASON, expected_digest=current)
        self.assertEqual(intel.accepted_claim_ids(self.db), ['rel-1'])

    def test_pdf_renders_accepted_claim_and_no_shared_report_cve_inference(self):
        node = claim()
        node['reports']['edges'][0]['node']['description'] = 'Unrelated CVE-2026-99999 and CVSS 9.9 in a shared report.'
        self.sync(node); intel.save_review(self.db, 'rel-1', 'probable', REASON)
        captured = []
        original = report_layout.FPDF.multi_cell
        def capture(obj, *args, **kwargs):
            captured.append(kwargs.get('text', ''))
            return original(obj, *args, **kwargs)
        with patch.object(report_layout.FPDF, 'multi_cell', capture):
            pdf = intelligence_pdf.make_intelligence_pdf('2026-10-06', '2026-10-06', self.accepted())
        self.assertTrue(pdf.startswith(b'%PDF-'))
        text = '\n'.join(captured)
        self.assertIn('https://example.org/evidence', text)
        self.assertIn('http://127.0.0.1:8080/dashboard/analyses/reports/report-1', text)
        self.assertIn('استهداف دولة', text)
        self.assertIn('نوع الجهة أو البرمجية', text)
        self.assertIn('Synthetic source report', text)
        self.assertIn(REASON, text)
        self.assertIn('CVSS:', text)
        self.assertNotIn('CVE-2026-99999', text)
        self.assertIn('مرجّح', text)

    def test_pdf_defensively_excludes_unreviewed_and_stale(self):
        self.sync(claim())
        entries = list(self.db.intelligence_claims.find({}, {'_id': 0}))
        captured = []
        original = report_layout.FPDF.multi_cell
        def capture(obj, *args, **kwargs):
            captured.append(kwargs.get('text', ''))
            return original(obj, *args, **kwargs)
        with patch.object(report_layout.FPDF, 'multi_cell', capture):
            pdf = intelligence_pdf.make_intelligence_pdf('2026-10-06', '2026-10-06', entries)
        self.assertTrue(pdf.startswith(b'%PDF-'))
        self.assertNotIn('Test malware', '\n'.join(captured))


if __name__ == '__main__':
    unittest.main()
