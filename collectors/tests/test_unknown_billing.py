import tempfile
import unittest
from pathlib import Path
from unittest.mock import Mock, patch
from leakradar.approval_watcher import ApprovalWatcher, SpendLedger, FAILED_LABEL, DONE_LABEL
from leakradar.client import LeakRadarError
from test_leakradar import FakeOpenCTI, EVENT, entity


class UnknownBillingTests(unittest.TestCase):
    def test_unknown_outcome_is_not_a_new_purchase_on_next_poll(self):
        with tempfile.TemporaryDirectory() as tmp:
            ledger=SpendLedger(str(Path(tmp)/'ledger.json'))
            client=Mock(); client.unlock_run.side_effect=LeakRadarError('synthetic transport failure')
            octi=FakeOpenCTI([entity()])
            watcher=ApprovalWatcher(octi,client,lambda _:EVENT,lambda _:True,ledger,logger=lambda *a,**k:None)
            watcher.poll_once(); watcher.poll_once()
            self.assertEqual(client.unlock_run.call_count,1)
            self.assertEqual(ledger.spent_today('manual'),1)
            self.assertIn(('rep-1',FAILED_LABEL),octi.added)
            self.assertNotIn(('rep-1',DONE_LABEL),octi.added)

    def test_unknown_and_committed_are_held_after_restart(self):
        for state in ('unknown','committed'):
            with self.subTest(state=state),tempfile.TemporaryDirectory() as tmp:
                path=str(Path(tmp)/'ledger.json')
                SpendLedger(path).record('lr-1',state,mode='manual')
                octi=FakeOpenCTI([entity()]); client=Mock()
                watcher=ApprovalWatcher(octi,client,lambda _:EVENT,lambda _:True,SpendLedger(path),logger=lambda *a,**k:None)
                watcher.poll_once()
                client.unlock_run.assert_not_called()
                self.assertNotIn(('rep-1',DONE_LABEL),octi.added)

    def test_failed_ledger_write_prevents_billable_request(self):
        with tempfile.TemporaryDirectory() as tmp:
            ledger=SpendLedger(str(Path(tmp)/'ledger.json'))
            with patch.object(Path,'write_text',side_effect=OSError('synthetic disk error')):
                with self.assertRaises(RuntimeError):
                    ledger.record('lr-1','committed',mode='manual')

    def test_paid_but_censored_halts_the_rest_of_the_batch(self):
        with tempfile.TemporaryDirectory() as tmp:
            ledger=SpendLedger(str(Path(tmp)/'ledger.json'))
            ledger.record('different-record','paid-but-censored',mode='manual')
            client=Mock(); octi=FakeOpenCTI([entity()])
            watcher=ApprovalWatcher(octi,client,lambda _:EVENT,lambda _:True,ledger,logger=lambda *a,**k:None)
            watcher.poll_once()
            client.unlock_run.assert_not_called()
            self.assertEqual(ledger.spent_today('manual'),1)

    def test_corrupt_ledger_is_not_treated_as_no_previous_spending(self):
        with tempfile.TemporaryDirectory() as tmp:
            path=Path(tmp)/'ledger.json'; path.write_text('{invalid',encoding='utf8')
            with self.assertRaises(RuntimeError): SpendLedger(str(path))
