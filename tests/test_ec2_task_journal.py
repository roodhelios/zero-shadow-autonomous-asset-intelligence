"""Native journal-first consumption and explicit mirror recovery with no AWS service."""

from contextlib import redirect_stderr, redirect_stdout
from io import StringIO
import multiprocessing
import os
from pathlib import Path
import sqlite3
import tempfile
import unittest
from unittest.mock import patch

from database import ec2_task_journal as journaled
from database import ec2_task_acceptance as tasks


def worker(journal, mirror, inputs, barrier, queue, stop_after_journal=False):
    with patch('socket.socket', side_effect=AssertionError('network forbidden')):
        if barrier is not None: barrier.wait(timeout=10)
        try:
            if stop_after_journal:
                with patch.object(journaled, 'sync_receipt', side_effect=lambda *a,**k: os._exit(23)):
                    journaled.accept_journaled(journal, mirror, **inputs)
            else:
                journaled.accept_journaled(journal, mirror, **inputs)
        except tasks.TaskAlreadyAccepted:
            queue.put('duplicate')
        else:
            queue.put('accepted')


class JournaledAcceptanceTests(unittest.TestCase):
    def setUp(self):
        self.inputs, self.invalid = tasks._fixture_inputs()
        self.selection = {name:self.inputs[name] for name in tasks.IDENTITY}
        self.temporary = tempfile.TemporaryDirectory(); self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name)
        self.journal = self.root/'journal.sqlite'; self.mirror = self.root/'working.sqlite'
        tasks.initialize(self.journal); tasks.initialize(self.mirror)
        guard = patch('socket.socket', side_effect=AssertionError('network forbidden'))
        guard.start(); self.addCleanup(guard.stop)

    def count(self, path):
        with sqlite3.connect(path) as connection:
            return connection.execute('SELECT count(*) FROM task_acceptance').fetchone()[0]

    def accept(self):
        return journaled.accept_journaled(self.journal, self.mirror, **self.inputs)

    def sync(self):
        return journaled.sync_receipt(self.journal, self.mirror, **self.selection)

    def test_complete_native_review_commits_both_receipts(self):
        result = self.accept()
        self.assertTrue(result['journal_consumption_committed'])
        self.assertEqual(self.count(self.journal), 1); self.assertEqual(self.count(self.mirror), 1)
        self.assertEqual(tasks.read_acceptance(self.journal, **self.selection)['review'],
                         tasks.read_acceptance(self.mirror, **self.selection)['review'])
        self.assertFalse(result['global_one_time_use_established'])

    def test_stale_mirror_cannot_accept_again_and_sync_is_idempotent(self):
        old = self.mirror.read_bytes(); self.accept(); self.mirror.write_bytes(old)
        with self.assertRaises(tasks.TaskAlreadyAccepted): self.accept()
        self.assertEqual(self.count(self.mirror), 0)
        self.assertTrue(self.sync()['mirror_receipt_inserted'])
        self.assertFalse(self.sync()['mirror_receipt_inserted'])

    def test_invalid_issued_task_never_consumes_either_store(self):
        with self.assertRaises(ValueError):
            journaled.accept_journaled(self.journal, self.mirror, **self.invalid)
        self.assertEqual(self.count(self.journal), 0); self.assertEqual(self.count(self.mirror), 0)

    def test_mirror_failure_leaves_consumption_and_recoverable_receipt(self):
        with patch.object(journaled, '_mirror_row', side_effect=sqlite3.OperationalError('fixture failure')):
            with self.assertRaises(sqlite3.OperationalError): self.accept()
        self.assertEqual(self.count(self.journal), 1); self.assertEqual(self.count(self.mirror), 0)
        with self.assertRaises(tasks.TaskAlreadyAccepted): self.accept()
        self.assertTrue(self.sync()['mirror_receipt_inserted'])

    def test_conflicting_mirror_receipt_is_never_overwritten(self):
        self.accept()
        with sqlite3.connect(self.mirror) as connection:
            connection.execute("UPDATE task_acceptance SET accepted_at='different supplied claim'")
        before = self.mirror.read_bytes()
        with self.assertRaises(ValueError): self.sync()
        self.assertEqual(self.mirror.read_bytes(), before)

    def test_same_store_alias_rejected_before_consumption(self):
        with self.assertRaises(ValueError):
            journaled.accept_journaled(self.journal, self.journal, **self.inputs)
        alias = self.root/'alias.sqlite'; alias.symlink_to(self.journal)
        with self.assertRaises(ValueError):
            journaled.accept_journaled(self.journal, alias, **self.inputs)
        self.assertEqual(self.count(self.journal), 0)

    def test_missing_or_corrupt_journal_receipt_cannot_be_copied(self):
        with self.assertRaises(ValueError): self.sync()
        self.accept()
        with sqlite3.connect(self.journal) as connection:
            connection.execute("UPDATE task_acceptance SET review_json='{}'")
        before = self.mirror.read_bytes()
        with self.assertRaises(ValueError): self.sync()
        self.assertEqual(self.mirror.read_bytes(), before)

    def test_old_journal_and_mirror_restores_can_defeat_replay_protection(self):
        old_journal, old_mirror = self.journal.read_bytes(), self.mirror.read_bytes()
        self.accept(); self.journal.write_bytes(old_journal); self.mirror.write_bytes(old_mirror)
        self.assertTrue(self.accept()['journal_consumption_committed'])

    def test_abrupt_exit_after_journal_commit_is_not_automatically_reaccepted(self):
        context = multiprocessing.get_context('spawn'); queue = context.Queue()
        child = context.Process(target=worker, args=(self.journal,self.mirror,self.inputs,None,queue,True))
        child.start(); child.join(15)
        if child.is_alive(): child.terminate(); child.join(); self.fail('child timed out')
        self.assertEqual(child.exitcode, 23)
        self.assertEqual(self.count(self.journal), 1); self.assertEqual(self.count(self.mirror), 0)
        with self.assertRaises(tasks.TaskAlreadyAccepted): self.accept()
        self.assertTrue(self.sync()['mirror_receipt_inserted'])
        queue.close(); queue.join_thread()

    def test_two_processes_share_one_consumption_with_separate_mirrors(self):
        other = self.root/'other.sqlite'; tasks.initialize(other)
        context = multiprocessing.get_context('spawn'); barrier = context.Barrier(2); queue = context.Queue()
        children = [context.Process(target=worker,args=(self.journal,m,self.inputs,barrier,queue))
                    for m in (self.mirror,other)]
        for child in children: child.start()
        for child in children:
            child.join(15)
            if child.is_alive(): child.terminate(); child.join(); self.fail('child timed out')
            self.assertEqual(child.exitcode, 0)
        self.assertEqual(sorted(queue.get(timeout=5) for _ in children), ['accepted','duplicate'])
        self.assertEqual(self.count(self.mirror)+self.count(other), 1)
        queue.close(); queue.join_thread()

    def test_sync_cli_and_private_failure_output(self):
        self.accept()
        args = ['sync',str(self.journal),str(self.mirror)]
        for name, value in self.selection.items(): args += ['--'+name.replace('_','-'),str(value)]
        out, err = StringIO(), StringIO()
        with redirect_stdout(out), redirect_stderr(err): self.assertEqual(journaled.main(args),0)
        self.assertNotIn(str(self.root),out.getvalue())
        bad = args.copy(); bad[1] = str(self.root/'private-missing.sqlite')
        out, err = StringIO(), StringIO()
        with redirect_stdout(out), redirect_stderr(err): self.assertEqual(journaled.main(bad),2)
        self.assertEqual(out.getvalue(),''); self.assertNotIn(str(self.root),err.getvalue())

    def test_accept_cli_reads_all_selected_signed_originals(self):
        names = ('export','roster','request','issuance','issuer_policy','claim','collector_policy')
        args = ['accept',str(self.journal),str(self.mirror)]
        for name in names:
            path = self.root/(name+'.json'); path.write_bytes(self.inputs[name]); args.append(str(path))
        for name,value in self.inputs.items():
            if name not in names: args += ['--'+name.replace('_','-'),str(value)]
        out, err = StringIO(), StringIO()
        with redirect_stdout(out), redirect_stderr(err): self.assertEqual(journaled.main(args),0)
        self.assertEqual(err.getvalue(),''); self.assertNotIn(str(self.root),out.getvalue())
        self.assertEqual(self.count(self.journal),1); self.assertEqual(self.count(self.mirror),1)

    def test_documented_demo(self):
        self.assertTrue(journaled.exercise()['working_store_rollback_replay_rejected'])


if __name__ == '__main__': unittest.main()
