"""Native SQLite history retains review claims without turning them into acceptance."""

from concurrent.futures import ThreadPoolExecutor
from contextlib import redirect_stderr, redirect_stdout
from io import StringIO
import json
from pathlib import Path
import shutil
import sqlite3
import unittest
import uuid
from unittest.mock import patch

from database import inventory_response_history as history
from database import inventory_task_authority as authority
from database import inventory_task_review as review
from tests import test_inventory_task_authority as authority_tests


class ResponseHistoryTests(unittest.TestCase):
    def test_verify_backup_cli_keeps_original_and_retains_no_restore(self):
        first=self.retain();raw=self.journal.read_bytes()
        args=['verify-backup',str(self.journal),'--audience','fixture-recipient',
            '--expected-journal-id',self.selected['journal_id'],
            '--expected-head-sha256',first['head_sha256'],
            '--expected-backup-sha256',authority.digest(raw)]
        before={p.name for p in self.root.iterdir()}
        with redirect_stdout(StringIO()) as out:self.assertEqual(history.main(args),0)
        result=json.loads(out.getvalue())
        self.assertEqual(result['status'],'response_history_backup_verified')
        self.assertFalse(result['artifacts_retained']);self.assertFalse(result['backup_latest_verified'])
        self.assertEqual(self.journal.read_bytes(),raw)
        self.assertEqual({p.name for p in self.root.iterdir()},before)
        for flag in ('--expected-backup-sha256','--expected-head-sha256'):
            changed=args.copy();changed[changed.index(flag)+1]='0'*64
            with redirect_stdout(StringIO()) as out,redirect_stderr(StringIO()) as err:
                self.assertEqual(history.main(changed),2)
            self.assertEqual(out.getvalue(),'');self.assertNotIn(str(self.root),err.getvalue())
            self.assertEqual(self.journal.read_bytes(),raw)

    packet = authority_tests.TaskAuthorityTests.packet
    response = authority_tests.TaskAuthorityTests.response
    sign = authority_tests.TaskAuthorityTests.sign
    verify = authority_tests.TaskAuthorityTests.verify

    def setUp(self):
        authority_tests.TaskAuthorityTests.setUp(self)
        guard=patch('socket.socket',side_effect=AssertionError('network forbidden'))
        guard.start();self.addCleanup(guard.stop)
        self.journal=self.root/'responses.sqlite'
        self.selected=history.initialize(self.journal,audience='fixture-recipient')
        self.first=self.package('accept_proposal')

    def package(self, decision):
        previous=self.response_data,self.shared
        try:
            self.response_data=self.response(self.packet_data,decision=decision)
            self.shared=self.shared|dict(expected_response_sha256=authority.digest(self.response_data))
            signed=review._render(self.sign()); report=review._render(self.verify(signed))
            args=(self.database,self.original.read_bytes(),self.packet_data,self.response_data,signed,report)
            options=self.shared|dict(expected_report_sha256=authority.digest(report),
                                     expected_attestation_sha256=authority.digest(signed))
            return args,options
        finally:self.response_data,self.shared=previous

    def retain(self, package=None, head=None, **changes):
        args,options=self.first if package is None else package
        return history.retain_review(self.journal,*args,expected_journal_id=self.selected['journal_id'],
            expected_head_sha256=self.selected['head_sha256'] if head is None else head,**(options|changes))

    def inspect(self, head, **changes):
        return history.inspect(self.journal,**(dict(expected_journal_id=self.selected['journal_id'],
            expected_head_sha256=head,audience='fixture-recipient')|changes))

    def test_initialize_and_full_history_receipt_do_not_claim_acceptance(self):
        self.assertEqual(self.inspect(self.selected['head_sha256'])['event_count'],0)
        self.assertEqual(self.journal.stat().st_mode&0o777,0o600)
        retained=self.retain()
        self.assertEqual(self.inspect(retained['head_sha256'])['event_count'],1)
        for key in ('accepted_ownership','remediation_performed','historical_signatures_reverified',
                    'latest_global_state_verified'):
            self.assertFalse(retained[key])
        self.assertEqual(self.database.read_bytes(),self.before)

    def test_recovery_demo_removes_original_restores_and_records_verified_successor(self):
        with redirect_stdout(StringIO()) as output:
            self.assertEqual(history.main(['recovery-demo']),0)
        result=json.loads(output.getvalue())
        self.assertEqual(result['status'],'response_history_recovery_exercise_passed')
        self.assertEqual((result['backup_event_count'],result['restored_event_count']),(1,2))
        for name in ('original_journal_removed','wrong_backup_pin_rejected','exact_bytes_restored',
                     'verified_successor_recorded','backup_unchanged','older_backup_rejects_newer_head',
                     'older_backup_accepts_older_head','assessment_unchanged'):
            self.assertTrue(result[name])
        for name in ('latest_global_state_verified','historical_signatures_reverified',
                     'accepted_ownership','remediation_performed','artifacts_retained'):
            self.assertFalse(result[name])
        for private in ('journal_id','head_sha256','fixture-team-key','task-authority-demo-'):
            self.assertNotIn(private,output.getvalue())

    def test_closed_backup_restore_and_resumed_native_history(self):
        first=self.retain(); original=self.journal.read_bytes()
        selection=dict(expected_journal_id=self.selected['journal_id'],
            expected_head_sha256=first['head_sha256'],audience='fixture-recipient')
        backup=self.root/'backup.sqlite';restored=self.root/'restored.sqlite'
        made=history.copy_history(self.journal,backup,**selection)
        self.assertEqual(backup.read_bytes(),original)
        receipt=history.copy_history(backup,restored,expected_backup_sha256=made['backup_sha256'],**selection)
        self.assertEqual(receipt['status'],'response_history_backup_restored')
        self.assertEqual(restored.stat().st_mode&0o777,0o600)
        self.assertEqual(restored.read_bytes(),original)
        self.assertFalse(receipt['backup_latest_verified'])
        self.journal=restored
        second=self.retain(self.package('decline_proposal'),head=first['head_sha256'])
        self.assertEqual(second['event_count'],2)
        self.assertEqual(backup.read_bytes(),original)
        with self.assertRaises(ValueError):history.inspect(backup,**(selection|dict(expected_head_sha256=second['head_sha256'])))

    def test_backup_pins_schema_identity_and_existing_outputs_fail_without_publication(self):
        selection=dict(expected_journal_id=self.selected['journal_id'],
            expected_head_sha256=self.selected['head_sha256'],audience='fixture-recipient')
        output=self.root/'copy.sqlite'
        for changed in [dict(expected_head_sha256='0'*64),dict(audience='wrong-audience'),
                        dict(expected_journal_id=str(uuid.uuid4()))]:
            with self.assertRaises(ValueError):history.copy_history(self.journal,output,**(selection|changed))
            self.assertFalse(output.exists())
        with patch.object(history,'inspect',side_effect=AssertionError('pin must precede SQLite parse')):
            with self.assertRaises(ValueError):history.copy_history(self.journal,output,expected_backup_sha256='0'*64,**selection)
        output.write_bytes(b'preserve-existing')
        with self.assertRaises(FileExistsError):history.copy_history(self.journal,output,**selection)
        self.assertEqual(output.read_bytes(),b'preserve-existing')
        self.assertEqual(list(self.root.glob('.response-history-*')),[])

    def test_backup_rejects_unsafe_source_destination_sidecars_and_extra_schema(self):
        selection=dict(expected_journal_id=self.selected['journal_id'],
            expected_head_sha256=self.selected['head_sha256'],audience='fixture-recipient')
        output=self.root/'backup.sqlite';sidecar=self.root/'backup.sqlite-journal'
        sidecar.write_bytes(b'preserve-sidecar')
        with self.assertRaises(ValueError):history.copy_history(self.journal,output,**selection)
        self.assertEqual(sidecar.read_bytes(),b'preserve-sidecar');self.assertFalse(output.exists())
        sidecar.unlink();self.journal.chmod(0o644)
        with self.assertRaises(ValueError):history.copy_history(self.journal,output,**selection)
        self.journal.chmod(0o600)
        with sqlite3.connect(self.journal) as connection:connection.execute('CREATE TABLE unexpected(value TEXT)')
        with self.assertRaises(ValueError):history.copy_history(self.journal,output,**selection)
        self.assertFalse(output.exists());self.assertEqual(list(self.root.glob('.response-history-*')),[])

    def test_backup_and_restore_actual_cli_leave_source_unchanged(self):
        output=self.root/'backup.sqlite';restored=self.root/'restored.sqlite';original=self.journal.read_bytes()
        flags=['--audience','fixture-recipient','--expected-journal-id',self.selected['journal_id'],
               '--expected-head-sha256',self.selected['head_sha256']]
        with redirect_stdout(StringIO()) as out:
            self.assertEqual(history.main(['backup',str(self.journal),'--output',str(output),*flags]),0)
        receipt=json.loads(out.getvalue())
        with redirect_stdout(StringIO()) as out:
            self.assertEqual(history.main(['restore',str(output),'--output',str(restored),
                '--expected-backup-sha256',receipt['backup_sha256'],*flags]),0)
        self.assertNotIn(str(self.root),out.getvalue())
        self.assertEqual(self.journal.read_bytes(),original)
        self.assertEqual(restored.read_bytes(),original)

    def test_ordered_successor_and_stale_predecessor_rejection(self):
        first=self.retain(); second=self.retain(self.package('decline_proposal'),head=first['head_sha256'])
        self.assertEqual(second['event_count'],2)
        with self.assertRaises(ValueError):self.retain(self.package('needs_information'))
        self.assertEqual(self.inspect(second['head_sha256'])['event_count'],2)
        with self.assertRaises(ValueError):self.retain(head=second['head_sha256'])

    def test_exact_retry_recovers_lost_commit_receipt_without_a_duplicate(self):
        first=self.retain(); recovered=self.retain()
        self.assertTrue(recovered['exact_retry_recovered'])
        self.assertEqual((first['head_sha256'],first['event_count']),
                         (recovered['head_sha256'],recovered['event_count']))
        self.assertTrue(self.retain(head=first['head_sha256'])['exact_retry_recovered'])
        with self.assertRaises(ValueError):self.retain(at='2026-12-27T10:00:00Z')
        self.assertEqual(self.inspect(first['head_sha256'])['event_count'],1)

    def test_report_pin_edits_and_revoked_policy_reject_before_opening_journal(self):
        args,options=self.first
        changed=json.loads(args[-1]);changed['accepted_ownership']=True
        edited=review._render(changed)
        revoked=json.loads(self.enrollment_data);revoked['key_policy']['keys'][0]['state']='revoked'
        policy=review._render(revoked)
        with patch.object(history,'_open',side_effect=AssertionError('must not touch history')):
            with self.assertRaises(ValueError):self.retain(expected_report_sha256='0'*64)
            with self.assertRaises(ValueError):
                self.retain((args[:-1]+(edited,),options|dict(expected_report_sha256=authority.digest(edited))))
            with self.assertRaises(ValueError):
                self.retain(enrollment_data=policy,expected_enrollment_sha256=authority.digest(policy))

    def test_independent_identity_audience_and_head_reject_other_histories(self):
        for changes in (dict(expected_journal_id=str(uuid.uuid4())),dict(audience='other-recipient'),
                        dict(expected_head_sha256='0'*64)):
            with self.subTest(changes=changes),self.assertRaises(ValueError):
                history.inspect(self.journal,**(dict(expected_journal_id=self.selected['journal_id'],
                    expected_head_sha256=self.selected['head_sha256'],audience='fixture-recipient')|changes))
        other=self.root/'other.sqlite'; selected=history.initialize(other,audience='fixture-recipient')
        self.assertNotEqual(selected['journal_id'],self.selected['journal_id'])
        with self.assertRaises(ValueError):
            history.inspect(other,expected_journal_id=self.selected['journal_id'],
                expected_head_sha256=self.selected['head_sha256'],audience='fixture-recipient')

    def test_native_concurrent_distinct_reports_have_one_predecessor_winner(self):
        packages=[self.first,self.package('decline_proposal')]
        def attempt(package):
            try:return self.retain(package)
            except (ValueError,sqlite3.DatabaseError):return None
        with ThreadPoolExecutor(max_workers=2) as workers:results=list(workers.map(attempt,packages))
        winners=[r for r in results if r is not None]
        self.assertEqual(len(winners),1)
        self.assertEqual(self.inspect(winners[0]['head_sha256'])['event_count'],1)

    def test_tail_rollback_and_changed_stored_report_are_detected_relative_to_selected_head(self):
        first=self.retain(); second=self.retain(self.package('decline_proposal'),head=first['head_sha256'])
        with sqlite3.connect(self.journal) as connection:
            connection.execute('DELETE FROM response_history_events WHERE sequence=2')
        with self.assertRaises(ValueError):self.inspect(second['head_sha256'])
        self.assertEqual(self.inspect(first['head_sha256'])['event_count'],1)
        with sqlite3.connect(self.journal) as connection:
            connection.execute('UPDATE response_history_events SET report=? WHERE sequence=1',(b'{}',))
        with self.assertRaises(ValueError):self.inspect(first['head_sha256'])

    def test_copies_keep_identity_and_do_not_establish_global_uniqueness(self):
        first=self.retain(); copied=self.root/'copy.sqlite';shutil.copyfile(self.journal,copied);copied.chmod(0o600)
        receipt=history.inspect(copied,expected_journal_id=self.selected['journal_id'],
            expected_head_sha256=first['head_sha256'],audience='fixture-recipient')
        self.assertEqual(receipt['event_count'],1)
        self.assertFalse(receipt['latest_global_state_verified'])

    def test_private_file_sidecar_schema_and_capacity_guards(self):
        first=self.retain()
        with self.assertRaises(FileExistsError):history.initialize(self.journal,audience='fixture-recipient')
        link=self.root/'link';link.symlink_to(self.journal)
        with self.assertRaises(ValueError):history.inspect(link,expected_journal_id=self.selected['journal_id'],
            expected_head_sha256=first['head_sha256'],audience='fixture-recipient')
        self.journal.chmod(0o644)
        with self.assertRaises(ValueError):self.inspect(first['head_sha256'])
        self.journal.chmod(0o600)
        sidecar=Path(str(self.journal)+'-wal');sidecar.write_bytes(b'inert')
        with self.assertRaises(ValueError):self.inspect(first['head_sha256'])
        sidecar.unlink()
        with patch.object(history,'MAX_EVENTS',1),self.assertRaises(ValueError):
            self.retain(self.package('decline_proposal'),head=first['head_sha256'])
        with sqlite3.connect(self.journal) as connection:
            connection.execute('CREATE VIEW unexpected AS SELECT 1')
        with self.assertRaises(ValueError):self.inspect(first['head_sha256'])

    def test_assessment_cannot_be_used_as_the_response_journal(self):
        args,options=self.first
        with self.assertRaises(ValueError):
            history.retain_review(self.database,*args,expected_journal_id=self.selected['journal_id'],
                expected_head_sha256=self.selected['head_sha256'],**options)
        self.assertEqual(self.database.read_bytes(),self.before)

    def test_cli_demo_runs_native_verification_and_hides_private_records(self):
        with redirect_stdout(StringIO()) as out,redirect_stderr(StringIO()) as err:
            self.assertEqual(history.main(['demo']),0)
        value=json.loads(out.getvalue())
        self.assertEqual(value['event_count'],1);self.assertTrue(value['exact_retry_recovered'])
        self.assertTrue(value['complete_history_reproduced']);self.assertFalse(value['accepted_ownership'])
        for private in ('fixture-recipient','fixture-team-key','assessment.sqlite',str(self.root)):
            self.assertNotIn(private,out.getvalue()+err.getvalue())


if __name__=='__main__':unittest.main()
