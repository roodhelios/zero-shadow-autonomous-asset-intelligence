"""Native recipient-local revision selection, rollback detection and concurrent acceptance."""

from contextlib import redirect_stderr, redirect_stdout
from io import StringIO
import json
import multiprocessing
from pathlib import Path
import shutil
import sqlite3
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

from database import inventory_response_acceptance as acceptance
from database import inventory_response_authority as authority
from database.inventory_identity_responses import _digest, _json
from engine.demo_response_acceptance import inputs, exercise


def worker(store, arguments, ready, start, results):
    ready.put(True)
    start.wait(10)
    try:
        acceptance.accept_response(store, **arguments, expected_previous_sha256=None)
        results.put('accepted')
    except ValueError:
        results.put('rejected')


class AcceptanceTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name)
        self.arguments, self.signer = inputs(self.root, return_signer=True)
        self.before = self.arguments['database'].read_bytes()
        self.store = self.root / 'accepted.sqlite'
        acceptance.initialize(self.store)

    def accept(self, predecessor=None, **changes):
        with patch('socket.socket', side_effect=AssertionError('network forbidden')):
            return acceptance.accept_response(self.store, **(self.arguments | changes),
                expected_previous_sha256=predecessor)

    def test_accept_read_and_recovery_do_not_reverify_or_change_assessment(self):
        result = self.accept()
        with patch.object(authority, 'verify_response', side_effect=AssertionError('historical read only')):
            receipt = acceptance.read_acceptance(self.store, expected_head_sha256=result['head_sha256'])
        self.assertEqual(receipt['revision_count'], 1)
        self.assertEqual(receipt['review']['response_review']['responded_group_count'], 1)
        self.assertTrue(receipt['stored_review_not_reverified'])
        for key in ('source_truth_verified', 'reviewer_identity_verified', 'correlation_changed', 'automatic_action'):
            self.assertFalse(receipt[key])
        self.assertEqual(self.arguments['database'].read_bytes(), self.before)
        self.assertEqual(self.store.stat().st_mode & 0o777, 0o600)

    def test_stale_retry_and_duplicate_review_reject_without_changing_store(self):
        result = self.accept()
        before = self.store.read_bytes()
        for predecessor in (None, '0' * 64, result['head_sha256']):
            with self.assertRaises(ValueError):
                self.accept(predecessor)
        self.assertEqual(self.store.read_bytes(), before)

    def test_expired_or_bad_signature_never_opens_store(self):
        bad = json.loads(self.arguments['attestation_data'])
        bad['signature_b64'] = 'A' * 88
        for changes in (dict(at='2026-12-15T13:00:00Z'), dict(attestation_data=_json(bad)),
                        dict(expected_enrollment_sha256='0' * 64), dict(expected_response_sha256='0' * 64)):
            with patch.object(acceptance, '_open', side_effect=AssertionError('store must stay closed')):
                with self.assertRaises(ValueError):
                    self.accept(**changes)
        with sqlite3.connect(self.store) as connection:
            self.assertEqual(acceptance._history(connection)[0], 0)

    def test_next_attestation_revision_and_old_copy_detected_by_new_head(self):
        first = self.accept()
        old_copy = self.root / 'old.sqlite'
        shutil.copyfile(self.store, old_copy)
        old_copy.chmod(0o600)
        response = json.loads(self.arguments['response_data'])
        response['responses'][0]['note'] = 'Recollect the original rows before any identity decision.'
        data = _json(response)
        options = {key:self.arguments[key] for key in ('enrollment_data','expected_enrollment_sha256',
            'expected_response_sha256','audience','at')}
        options['expected_response_sha256'] = _digest(data)
        attestation = authority.sign_response(self.arguments['database'], self.arguments['export_data'],
            data, **options, key_id='fixture-reviewer', seed=self.signer.encode(),
            issued_at=options['at'], expires_at='2026-12-15T13:00:00Z')
        second = self.accept(first['head_sha256'], response_data=data, attestation_data=_json(attestation),
            expected_response_sha256=_digest(data))
        head = second['head_sha256']
        self.assertEqual(acceptance.read_acceptance(self.store, expected_head_sha256=head)['revision_count'], 2)
        with self.assertRaises(ValueError):
            acceptance.read_acceptance(old_copy, expected_head_sha256=head)
        self.assertEqual(acceptance.read_acceptance(old_copy, expected_head_sha256=first['head_sha256'])['revision_count'], 1)

    def test_valid_foreign_audience_requires_separate_store(self):
        first = self.accept()
        before = self.store.read_bytes()
        enrollment = json.loads(self.arguments['enrollment_data'])
        enrollment['key_policy']['audience'] = 'other-recipient'
        data = _json(enrollment)
        options = {key:self.arguments[key] for key in ('expected_response_sha256', 'at')}
        options.update(enrollment_data=data, expected_enrollment_sha256=_digest(data), audience='other-recipient')
        attestation = authority.sign_response(self.arguments['database'], self.arguments['export_data'],
            self.arguments['response_data'], **options, key_id='fixture-reviewer', seed=self.signer.encode(),
            issued_at=options['at'], expires_at='2026-12-15T13:00:00Z')
        with self.assertRaisesRegex(ValueError, 'separate store'):
            self.accept(first['head_sha256'], **options, attestation_data=_json(attestation))
        self.assertEqual(self.store.read_bytes(), before)

    def test_failed_transaction_leaves_history_unchanged(self):
        first = self.accept()
        before = self.store.read_bytes()
        with patch.object(acceptance, '_history', side_effect=ValueError('injected after BEGIN')):
            with self.assertRaises(ValueError):
                self.accept(first['head_sha256'])
        self.assertEqual(self.store.read_bytes(), before)
        self.assertEqual(acceptance.read_acceptance(self.store,
            expected_head_sha256=first['head_sha256'])['revision_count'], 1)

    def test_tampered_report_and_extra_schema_reject(self):
        result = self.accept()
        with sqlite3.connect(self.store) as connection:
            connection.execute("UPDATE response_acceptance SET review_json='{}'")
        with self.assertRaises(ValueError):
            acceptance.read_acceptance(self.store, expected_head_sha256=result['head_sha256'])
        other = self.root / 'schema.sqlite'
        acceptance.initialize(other)
        with sqlite3.connect(other) as connection:
            connection.execute('CREATE TABLE unexpected(value TEXT)')
        with self.assertRaises(ValueError):
            acceptance.accept_response(other, **self.arguments, expected_previous_sha256=None)

    def test_private_paths_and_existing_init_are_rejected(self):
        before = self.store.read_bytes()
        with self.assertRaises(FileExistsError):
            acceptance.initialize(self.store)
        alias = self.root / 'alias.sqlite'
        alias.symlink_to(self.store)
        with self.assertRaises(OSError):
            acceptance.read_acceptance(alias, expected_head_sha256='0' * 64)
        self.store.chmod(0o644)
        with self.assertRaises(ValueError):
            self.accept()
        self.assertEqual(self.store.read_bytes(), before)

    def test_native_sqlite_capacity_failure_rolls_back_insert(self):
        before = self.store.read_bytes()
        with patch.object(acceptance, 'MAX_DATABASE_BYTES', self.store.stat().st_size):
            with self.assertRaises(sqlite3.DatabaseError):
                self.accept()
        self.assertEqual(self.store.read_bytes(), before)
        with sqlite3.connect(self.store) as connection:
            self.assertEqual(acceptance._history(connection)[0], 0)
        self.assertEqual(self.accept()['revision'], 1)

    def test_native_processes_with_same_predecessor_have_one_winner(self):
        context = multiprocessing.get_context('fork')
        ready, results, start = context.Queue(), context.Queue(), context.Event()
        workers = [context.Process(target=worker, args=(self.store,self.arguments,ready,start,results)) for _ in range(2)]
        try:
            for process in workers:
                process.start()
            for _ in workers:
                self.assertTrue(ready.get(timeout=10))
            start.set()
            self.assertEqual(sorted(results.get(timeout=15) for _ in workers), ['accepted','rejected'])
            for process in workers:
                process.join(10)
                self.assertEqual(process.exitcode, 0)
        finally:
            for process in workers:
                if process.is_alive():
                    process.terminate()
                    process.join()
            ready.close()
            results.close()

    def test_cli_init_accept_retained_files_then_read(self):
        store = self.root / 'cli.sqlite'
        with redirect_stdout(StringIO()):
            self.assertEqual(acceptance.main(['init',str(store)]), 0)
        paths = {}
        for name, field in [('export','export_data'),('responses','response_data'),
                            ('enrollment','enrollment_data'),('attestation','attestation_data')]:
            path = self.root / (name + '.json')
            path.write_bytes(self.arguments[field])
            path.chmod(0o600)
            paths[name] = path
        command = ['accept',str(store),str(self.arguments['database']),'--first']
        for name, path in paths.items():
            command += ['--' + name,str(path)]
        for name in ('expected_enrollment_sha256','expected_response_sha256','audience','at'):
            command += ['--' + name.replace('_','-'),self.arguments[name]]
        with redirect_stdout(StringIO()) as out:
            self.assertEqual(acceptance.main(command), 0)
        head = json.loads(out.getvalue())['head_sha256']
        self.assertEqual(acceptance.read_acceptance(store, expected_head_sha256=head)['revision_count'], 1)
        with redirect_stdout(StringIO()), redirect_stderr(StringIO()):
            self.assertEqual(acceptance.main(command), 2)

    def test_cli_private_receipt_and_sanitized_failure(self):
        result = self.accept()
        output = self.root / 'receipt.json'
        command = ['read', str(self.store), '--expected-head-sha256', result['head_sha256'], '--output', str(output)]
        with redirect_stdout(StringIO()):
            self.assertEqual(acceptance.main(command), 0)
        self.assertEqual(output.stat().st_mode & 0o777, 0o600)
        with redirect_stderr(StringIO()) as errors, redirect_stdout(StringIO()):
            self.assertEqual(acceptance.main(command), 2)
        self.assertNotIn(str(self.root), errors.getvalue())
        help_result = subprocess.run([sys.executable,'-m','engine','inventory','accepted-responses','--help'],
            cwd=Path(__file__).resolve().parents[1], capture_output=True, text=True)
        self.assertEqual(help_result.returncode, 0)
        self.assertEqual(exercise()['accepted_revisions'], 1)


if __name__ == '__main__':
    unittest.main()
