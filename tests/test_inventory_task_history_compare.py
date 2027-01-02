"""Native retained review branches remain intact during backup comparison."""

from contextlib import redirect_stderr, redirect_stdout
from io import StringIO
import json
from pathlib import Path
import sqlite3
import unittest
from unittest.mock import patch

from database import inventory_response_history as history
from database import inventory_task_history_compare as comparison
from database import inventory_task_authority as authority
from database import inventory_task_review as review
from tests import test_inventory_response_history as history_tests


class TaskHistoryComparisonTests(unittest.TestCase):
    packet=history_tests.ResponseHistoryTests.packet
    response=history_tests.ResponseHistoryTests.response
    sign=history_tests.ResponseHistoryTests.sign
    verify=history_tests.ResponseHistoryTests.verify
    package=history_tests.ResponseHistoryTests.package
    retain=history_tests.ResponseHistoryTests.retain
    setUp=history_tests.ResponseHistoryTests.setUp

    def copy(self, path, head):
        history.copy_history(self.journal,path,expected_journal_id=self.selected['journal_id'],
            expected_head_sha256=head,audience='fixture-recipient')

    def compare(self, left, right, left_head, right_head, **changes):
        settings=dict(expected_journal_id=self.selected['journal_id'],audience='fixture-recipient',
            expected_left_head_sha256=left_head,expected_right_head_sha256=right_head,
            expected_left_backup_sha256=authority.digest(left.read_bytes()),
            expected_right_backup_sha256=authority.digest(right.read_bytes()))|changes
        return comparison.compare(left,right,**settings),settings

    def test_empty_and_equal_histories_do_not_select_a_winner(self):
        right=self.root/'right.sqlite';head=self.selected['head_sha256'];self.copy(right,head)
        report,_=self.compare(self.journal,right,head,head)
        self.assertEqual(report['relationship'],'same_history');self.assertEqual(report['common_prefix_count'],0)
        self.assertEqual(report['left_entries'],[])
        for flag in ('winner_selected','recovery_authorized','stores_changed','accepted_ownership',
                     'historical_signatures_reverified','latest_global_state_verified'):
            self.assertFalse(report[flag])

    def test_native_signed_prefixes_and_divergent_tails_are_preserved(self):
        first=self.retain();right=self.root/'right.sqlite';self.copy(right,first['head_sha256'])
        second=self.retain(self.package('decline_proposal'),head=first['head_sha256'])
        before=[path.read_bytes() for path in (self.journal,right)]
        report,_=self.compare(self.journal,right,second['head_sha256'],first['head_sha256'])
        self.assertEqual(report['relationship'],'right_is_prefix')
        reverse,_=self.compare(right,self.journal,first['head_sha256'],second['head_sha256'])
        self.assertEqual(reverse['relationship'],'left_is_prefix')
        original=self.journal;self.journal=right
        third=self.retain(self.package('needs_information'),head=first['head_sha256']);self.journal=original
        report,settings=self.compare(original,right,second['head_sha256'],third['head_sha256'])
        self.assertEqual(report['relationship'],'diverged');self.assertEqual(report['common_prefix_count'],1)
        self.assertEqual((len(report['left_entries']),len(report['right_entries'])),(2,2))
        self.assertEqual(report['common_ancestor_sha256'],first['head_sha256'])
        received=review._render(report)
        self.assertEqual(comparison.verify_comparison(original,right,received,
            expected_comparison_sha256=authority.digest(received),**settings),report)
        self.assertEqual(original.read_bytes(),before[0])
        self.assertEqual(self.database.read_bytes(),self.before)

    def test_byte_pins_and_all_selector_shapes_precede_database_parsing(self):
        head=self.selected['head_sha256']
        with patch.object(history,'inspect',side_effect=AssertionError('must not parse')):
            with self.assertRaises(ValueError):
                self.compare(self.journal,self.journal,head,head,expected_left_backup_sha256='0'*64)
        with patch.object(history,'_file',side_effect=AssertionError('must not read')):
            with self.assertRaises(ValueError):
                self.compare(self.journal,self.journal,head,head,expected_right_backup_sha256='invalid')

    def test_identity_audience_stale_head_sidecar_and_corruption_reject(self):
        head=self.selected['head_sha256']
        for change in (dict(audience='other-recipient'),dict(expected_left_head_sha256='0'*64),
                       dict(expected_journal_id='00000000-0000-4000-8000-000000000000')):
            with self.assertRaises(ValueError):self.compare(self.journal,self.journal,head,head,**change)
        sidecar=Path(str(self.journal)+'-wal');sidecar.write_bytes(b'private fixture')
        with self.assertRaises(ValueError):self.compare(self.journal,self.journal,head,head)
        sidecar.unlink()
        with sqlite3.connect(self.journal) as connection:connection.execute('CREATE TABLE extra(value TEXT)')
        with self.assertRaises(ValueError):self.compare(self.journal,self.journal,head,head)

    def test_repinned_omitted_rows_wrong_flags_and_changed_summary_reject(self):
        first=self.retain();report,settings=self.compare(self.journal,self.journal,first['head_sha256'],first['head_sha256'])
        for edited in (report|dict(right_entries=[]),report|dict(winner_selected=True),
                       report|dict(common_prefix_count=0),report|dict(left_event_count=True)):
            data=review._render(edited)
            with self.assertRaises(ValueError):comparison.verify_comparison(self.journal,self.journal,data,
                expected_comparison_sha256=authority.digest(data),**settings)
        with patch.object(comparison,'compare',side_effect=AssertionError('must not open originals')):
            with self.assertRaises(ValueError):comparison.verify_comparison(self.journal,self.journal,b'{}',
                expected_comparison_sha256='0'*64,**settings)

    def test_cli_private_exclusive_output_and_read_only_receipt(self):
        first=self.retain();target=self.root/'comparison.json';head=first['head_sha256']
        flags=['--expected-journal-id',self.selected['journal_id'],'--audience','fixture-recipient']
        for side in ('left','right'):
            flags+=['--'+side,str(self.journal),'--expected-'+side+'-head-sha256',head,
                    '--expected-'+side+'-backup-sha256',authority.digest(self.journal.read_bytes())]
        before=self.journal.read_bytes()
        with redirect_stdout(StringIO()) as out:self.assertEqual(comparison.main(['compare',*flags,'--output',str(target)]),0)
        pin=json.loads(out.getvalue())['comparison_sha256'];data=target.read_bytes()
        self.assertEqual(target.stat().st_mode&0o777,0o600)
        self.assertNotIn(str(self.root),out.getvalue());self.assertNotIn(self.selected['journal_id'],out.getvalue())
        with redirect_stdout(StringIO()) as out:self.assertEqual(comparison.main(['verify',*flags,'--comparison',str(target),
            '--expected-comparison-sha256',pin]),0)
        with redirect_stdout(StringIO()) as out,redirect_stderr(StringIO()) as err:
            self.assertEqual(comparison.main(['compare',*flags,'--output',str(target)]),2)
        self.assertEqual(out.getvalue(),'');self.assertNotIn(str(self.root),err.getvalue())
        self.assertEqual(target.read_bytes(),data);self.assertEqual(self.journal.read_bytes(),before)

    def test_complete_native_demo(self):
        with redirect_stdout(StringIO()) as output:self.assertEqual(comparison.main(['demo']),0)
        result=json.loads(output.getvalue())
        self.assertEqual(result['relationship'],'diverged');self.assertEqual(result['common_prefix_count'],1)
        for name in ('native_sqlite','native_ed25519','complete_comparison_reproduced','repinned_omitted_tail_rejected'):
            self.assertTrue(result[name])
        self.assertFalse(result['artifacts_retained']);self.assertFalse(result['winner_selected'])
        for private in ('fixture-recipient','fixture-team-key','head_sha256','task-authority-demo-'):
            self.assertNotIn(private,output.getvalue())


if __name__=='__main__':unittest.main()
