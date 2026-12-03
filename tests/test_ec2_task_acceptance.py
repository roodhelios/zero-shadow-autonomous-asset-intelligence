"""Native transactions, separate processes and recovery for one local task store."""

import base64
from contextlib import redirect_stderr, redirect_stdout
import hashlib
from io import StringIO
import json
import multiprocessing
import os
from pathlib import Path
import sqlite3
import tempfile
import unittest
from unittest.mock import patch

from database import ec2_task_acceptance as store
from engine.discovery import ec2_task_issuance as issuer
from tests import test_ec2_task_issuance as fixtures


def worker(database, inputs, barrier, queue, exit_after_commit=False):
    with patch('socket.socket', side_effect=AssertionError('network forbidden')):
        if barrier is not None:
            barrier.wait(timeout=10)
        try:
            store.accept_capture(database, **inputs)
        except store.TaskAlreadyAccepted:
            queue.put('duplicate')
        else:
            if exit_after_commit:
                os._exit(23)
            queue.put('accepted')


class TaskAcceptanceTests(unittest.TestCase):
    def setUp(self):
        fixtures.TaskIssuanceTests.setUp(self)
        self.temporary = tempfile.TemporaryDirectory(prefix='ec2-accept-test-')
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name)
        self.database = self.root/'tasks.sqlite'
        store.initialize(self.database)
        self.inputs = dict(export=self.export, roster=self.roster, request=self.request_data,
            issuance=json.dumps(self.envelope, sort_keys=True).encode(), issuer_policy=self.issuer_data,
            claim=json.dumps(self.claim, sort_keys=True).encode(), collector_policy=self.policy_data,
            expected_request_sha256=hashlib.sha256(self.request_data).hexdigest(),
            expected_issuance_sha256=hashlib.sha256(json.dumps(self.envelope, sort_keys=True).encode()).hexdigest(),
            expected_issuer_policy_sha256=hashlib.sha256(self.issuer_data).hexdigest(),
            expected_claim_sha256=hashlib.sha256(json.dumps(self.claim, sort_keys=True).encode()).hexdigest(),
            expected_collector_policy_sha256=hashlib.sha256(self.policy_data).hexdigest(),
            expected_task_id=self.request['task_id'], scope='synthetic', account='111122223333',
            region='us-east-1', audience='fixture-review', at=self.settings['at'])
        self.selection = {name:self.inputs[name] for name in store.IDENTITY}

    def test_acceptance_survives_close_and_receipt_preserves_complete_verified_review(self):
        expected = issuer.verify_issued_capture(**self.inputs)
        result = store.accept_capture(self.database, **self.inputs)
        receipt = store.read_acceptance(self.database, **self.selection)
        self.assertEqual(receipt['review'], expected)
        self.assertEqual(receipt['review_sha256'],result['review_sha256'])
        self.assertTrue(receipt['one_time_acceptance_in_this_store'])
        self.assertTrue(receipt['stored_review_not_reverified'])
        self.assertFalse(receipt['review']['capture_review']['network_review']['selected_roster_matches'])
        with self.assertRaises(store.TaskAlreadyAccepted): store.accept_capture(self.database, **self.inputs)
        self.assertEqual(self.database.stat().st_mode & 0o777,0o600)

    def signed_inputs(self, request_data, task_id):
        changed_pin = hashlib.sha256(request_data).hexdigest()
        selected = self.selected | dict(expected_request_sha256=changed_pin, expected_task_id=task_id)
        envelope = issuer.issue_task(request_data, self.issuer_data, key_id='fixture-issuer',
                                     seed=self.issuer.encode(), **selected)
        claim = issuer.task_capture.create_claim(self.export,self.roster,request_data,self.policy_data,
            **(self.settings | dict(expected_request_sha256=changed_pin)), key_id='fixture-collector',
            seed=self.signer.encode(), captured_at=self.claim['captured_at'], expires_at=self.claim['expires_at'])
        encoded = lambda value:json.dumps(value, sort_keys=True).encode()
        return self.inputs | dict(request=request_data,expected_request_sha256=changed_pin,expected_task_id=task_id,
            issuance=encoded(envelope),expected_issuance_sha256=hashlib.sha256(encoded(envelope)).hexdigest(),
            claim=encoded(claim),expected_claim_sha256=hashlib.sha256(encoded(claim)).hexdigest())

    def test_valid_reissued_request_with_same_identity_is_still_consumed(self):
        store.accept_capture(self.database, **self.inputs)
        changed = self.signed_inputs(self.request_data+b'\n',self.request['task_id'])
        self.assertTrue(issuer.verify_issued_capture(**changed)['task_issuance']['task_signature_verified'])
        with self.assertRaises(store.TaskAlreadyAccepted): store.accept_capture(self.database, **changed)

    def test_another_legitimate_task_can_be_accepted_in_the_same_store(self):
        store.accept_capture(self.database, **self.inputs)
        next_id = 'fixture-task-next'
        request = json.dumps(self.request | dict(task_id=next_id),sort_keys=True).encode()
        changed = self.signed_inputs(request,next_id)
        self.assertEqual(store.accept_capture(self.database, **changed)['status'],'ec2_task_capture_accepted')
        self.assertEqual(store.read_acceptance(self.database, **(self.selection | dict(expected_task_id=next_id)))[
            'request_sha256'],changed['expected_request_sha256'])
        with sqlite3.connect(self.database) as connection:
            self.assertEqual(connection.execute('SELECT count(*) FROM task_acceptance').fetchone()[0],2)

    def test_failed_verification_does_not_open_or_consume_state(self):
        bad = json.dumps(self.envelope | {'signature_b64':base64.b64encode(bytes(64)).decode()}).encode()
        with patch.object(store,'_open',side_effect=AssertionError('must not open state')),self.assertRaises(ValueError):
            store.accept_capture(self.database, **(self.inputs | dict(issuance=bad,
                expected_issuance_sha256=hashlib.sha256(bad).hexdigest())))
        self.assertEqual(store.accept_capture(self.database, **self.inputs)['status'],'ec2_task_capture_accepted')

    def test_two_spawned_processes_have_exactly_one_winner(self):
        context = multiprocessing.get_context('spawn')
        barrier, queue = context.Barrier(2), context.Queue()
        processes = [context.Process(target=worker,args=(self.database,self.inputs,barrier,queue)) for _ in range(2)]
        try:
            for process in processes: process.start()
            for process in processes:
                process.join(timeout=15)
                self.assertEqual(process.exitcode,0)
            self.assertEqual(sorted(queue.get(timeout=5) for _ in processes),['accepted','duplicate'])
        finally:
            for process in processes:
                if process.is_alive(): process.terminate();process.join()
            queue.close();queue.join_thread()
        self.assertTrue(store.read_acceptance(self.database, **self.selection)['one_time_acceptance_in_this_store'])

    def test_process_exit_after_commit_recovers_without_success_output(self):
        context = multiprocessing.get_context('spawn')
        queue = context.Queue()
        process = context.Process(target=worker,args=(self.database,self.inputs,None,queue,True))
        try:
            process.start();process.join(timeout=15)
            self.assertEqual(process.exitcode,23)
        finally:
            if process.is_alive():process.terminate();process.join()
            queue.close();queue.join_thread()
        self.assertEqual(store.read_acceptance(self.database, **self.selection)['request_sha256'],self.inputs['expected_request_sha256'])
        with self.assertRaises(store.TaskAlreadyAccepted):store.accept_capture(self.database, **self.inputs)

    def test_failed_commit_rolls_back_before_a_later_success(self):
        connect = sqlite3.connect
        class FailedCommit(sqlite3.Connection):
            def commit(self): raise OSError('synthetic unavailable storage')
        def failing(*args, **kwargs):return connect(*args, **kwargs, factory=FailedCommit)
        with patch.object(store.sqlite3,'connect',side_effect=failing),self.assertRaises(OSError):
            store.accept_capture(self.database, **self.inputs)
        with self.assertRaises(ValueError):store.read_acceptance(self.database, **self.selection)
        self.assertEqual(store.accept_capture(self.database, **self.inputs)['status'],'ec2_task_capture_accepted')

    def test_capacity_rejection_does_not_consume_the_task(self):
        with patch.object(store,'MAX_TASKS',0),self.assertRaises(ValueError):store.accept_capture(self.database, **self.inputs)
        self.assertEqual(store.accept_capture(self.database, **self.inputs)['status'],'ec2_task_capture_accepted')

    def test_missing_store_and_existing_init_preserve_paths(self):
        before = self.database.read_bytes()
        with self.assertRaises(FileExistsError):store.initialize(self.database)
        with self.assertRaises(OSError):store.accept_capture(self.root/'missing.sqlite', **self.inputs)
        self.assertFalse((self.root/'missing.sqlite').exists())
        self.assertEqual(self.database.read_bytes(),before)

    def test_private_file_permissions_links_and_schema_are_required(self):
        self.database.chmod(0o644)
        with self.assertRaises(ValueError):store.accept_capture(self.database, **self.inputs)
        self.database.chmod(0o600)
        link=self.root/'link';link.symlink_to(self.database)
        with self.assertRaises(OSError):store.accept_capture(link, **self.inputs)
        link.unlink();os.link(self.database,link)
        with self.assertRaises(ValueError):store.accept_capture(self.database, **self.inputs)
        link.unlink()
        with sqlite3.connect(self.database) as connection:
            connection.execute('CREATE TABLE unrelated (value TEXT)')
        with self.assertRaises(ValueError):store.accept_capture(self.database, **self.inputs)

    def test_cli_accept_and_private_recovery_export_preserve_existing_output(self):
        args=['accept',str(self.database)]
        for name in ('export','roster','request','issuance','issuer_policy','claim','collector_policy'):
            path=self.root/name;path.write_bytes(self.inputs[name]);args.append(str(path))
        for name,value in self.inputs.items():
            if type(value) is str:args+=['--'+name.replace('_','-'),value]
        stdout,stderr=StringIO(),StringIO()
        with redirect_stdout(stdout),redirect_stderr(stderr):self.assertEqual(store.main(args),0)
        self.assertNotIn(str(self.root),stdout.getvalue());self.assertNotIn(self.request['task_id'],stdout.getvalue())
        stdout,stderr=StringIO(),StringIO()
        with redirect_stdout(stdout),redirect_stderr(stderr):self.assertEqual(store.main(args),2)
        self.assertEqual(stdout.getvalue(),'');self.assertNotIn(str(self.root),stderr.getvalue())
        read=['read',str(self.database),'--output',str(self.root/'receipt.json')]
        for name,value in self.selection.items():read+=['--'+name.replace('_','-'),value]
        with redirect_stdout(StringIO()),redirect_stderr(StringIO()):self.assertEqual(store.main(read),0)
        original=(self.root/'receipt.json').read_bytes()
        self.assertEqual((self.root/'receipt.json').stat().st_mode&0o777,0o600)
        with redirect_stdout(StringIO()),redirect_stderr(StringIO()):self.assertEqual(store.main(read),2)
        self.assertEqual((self.root/'receipt.json').read_bytes(),original)

    def test_expired_capture_cannot_burn_a_task(self):
        with patch.object(store,'_open',side_effect=AssertionError('must not open state')),self.assertRaises(ValueError):
            store.accept_capture(self.database, **(self.inputs | dict(at='2026-11-22T12:10:00Z')))
        self.assertEqual(store.accept_capture(self.database, **self.inputs)['status'],'ec2_task_capture_accepted')

    def test_corrupt_stored_review_rejects_receipt_export(self):
        store.accept_capture(self.database, **self.inputs)
        with sqlite3.connect(self.database) as connection:
            connection.execute("UPDATE task_acceptance SET review_json='{}'")
        with self.assertRaises(ValueError):store.read_acceptance(self.database, **self.selection)

    def test_complete_temporary_native_demo(self):
        self.assertTrue(store.exercise()['receipt_recovered'])
