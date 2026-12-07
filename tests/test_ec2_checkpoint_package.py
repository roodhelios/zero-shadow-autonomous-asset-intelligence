"""Native complete package retention, recipient selection and recovery."""

from contextlib import redirect_stderr, redirect_stdout
import io
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from database import ec2_checkpoint_package as package
from database import ec2_checkpoint_handoff as handoffs


class PackageTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.guard = patch('socket.socket', side_effect=AssertionError('network forbidden'))
        self.guard.start()
        self.addCleanup(self.guard.stop)
        (self.database, self.mirror, self.inputs, self.enrollment,
         self.policy, self.options, self.signing) = handoffs._fixture(self.root)
        self.checkpoint_path = self.root/'checkpoint.json'
        captured = handoffs.recovery.checkpoint(self.database, self.checkpoint_path, self.enrollment,
            expected_enrollment_sha256=self.options['expected_enrollment_sha256'])
        self.checkpoint = self.checkpoint_path.read_bytes()
        self.handoff = handoffs.sign(self.database, self.enrollment, self.checkpoint, self.policy,
            **self.options, **self.signing, expected_checkpoint_sha256=captured['checkpoint_sha256'],
            sequence=1, predecessor_sha256=handoffs.ZERO)
        self.options['expected_handoff_sha256'] = handoffs._sha(self.handoff)
        self.output = self.root/'package'
        self.head = self.root/'head.json'

    def create(self, **changes):
        return package.create(self.database, self.checkpoint, self.handoff, self.output,
                              self.enrollment, self.policy, **(self.options | changes))

    def accept(self, **changes):
        return package.accept(self.output, self.head, self.enrollment, self.policy,
                              bootstrap=True, **(self.options | changes))

    def test_complete_native_demo_and_private_exact_files(self):
        self.assertTrue(package.exercise()['duplicate_task_rejected'])
        self.create()
        self.assertEqual({p.name for p in self.output.iterdir()}, package.NAMES)
        self.assertEqual(self.output.stat().st_mode & 0o777, 0o700)
        self.assertTrue(all(p.stat().st_mode & 0o777 == 0o600 for p in self.output.iterdir()))
        self.assertEqual((self.output/'journal.sqlite').read_bytes(), self.database.read_bytes())

    def test_wrong_authority_or_offer_pin_precedes_sqlite_read_and_publication(self):
        with patch.object(package.recovery, '_closed', side_effect=AssertionError('opened database early')):
            for field in ('expected_handoff_sha256', 'expected_policy_sha256', 'expected_enrollment_sha256'):
                with self.subTest(field=field), self.assertRaises(ValueError):
                    self.create(**{field: '1'*64})
        self.assertFalse(self.output.exists())

    def test_each_tampered_file_rejects_before_head_change(self):
        self.create()
        for name in package.NAMES:
            path = self.output/name
            before = path.read_bytes()
            path.write_bytes(before+b'changed')
            with self.subTest(name=name), self.assertRaises((ValueError, package.sqlite3.DatabaseError)):
                self.accept()
            self.assertFalse(self.head.exists())
            path.write_bytes(before)

    def test_extra_file_symlink_and_mode_reject(self):
        self.create()
        extra = self.output/'unexpected'
        extra.write_text('keep')
        with self.assertRaises(ValueError): self.accept()
        extra.unlink()
        checkpoint = self.output/'checkpoint.json'
        checkpoint.unlink()
        checkpoint.symlink_to(self.checkpoint_path)
        with self.assertRaises(OSError): self.accept()
        checkpoint.unlink()
        checkpoint.write_bytes(self.checkpoint)
        checkpoint.chmod(0o644)
        with self.assertRaises(ValueError): self.accept()
        self.assertFalse(self.head.exists())

    def test_existing_directory_and_partial_copy_failure_preserve_others(self):
        self.output.mkdir(mode=0o700)
        marker = self.output/'keep'
        marker.write_text('keep')
        with self.assertRaises(ValueError): self.create()
        self.assertEqual(marker.read_text(), 'keep')
        marker.unlink()
        self.output.rmdir()
        actual = package.os.fchmod
        calls = []
        def failure(fd, mode):
            calls.append(fd)
            if len(calls) == 2: raise OSError('injected package copy failure')
            return actual(fd, mode)
        with patch.object(package.os, 'fchmod', side_effect=failure), self.assertRaises(OSError): self.create()
        self.assertFalse(self.output.exists())

    def test_quiescence_and_different_journal_identity_reject(self):
        sidecar = Path(str(self.database)+'-wal')
        sidecar.touch(mode=0o600)
        with self.assertRaises(ValueError): self.create()
        sidecar.unlink()
        other = self.root/'other.sqlite'
        handoffs.enrolled.initialize(other)
        with self.assertRaises(ValueError): package.create(other, self.checkpoint, self.handoff,
            self.output, self.enrollment, self.policy, **self.options)
        self.assertFalse(self.output.exists())

    def test_restore_requires_exact_accepted_offer_and_preserves_destination(self):
        self.create()
        accepted = self.accept()
        target = self.root/'restored.sqlite'
        target.write_bytes(b'preserve')
        with self.assertRaises(ValueError): package.restore(self.output, self.head, target,
            self.enrollment, self.policy, expected_accepted_sha256=accepted['accepted_sha256'], **self.options)
        self.assertEqual(target.read_bytes(), b'preserve')
        target.unlink()
        with self.assertRaises(ValueError): package.restore(self.output, self.head, target,
            self.enrollment, self.policy, expected_accepted_sha256='1'*64, **self.options)
        raw = handoffs.sign(self.database, self.enrollment, self.checkpoint, self.policy,
            **{k:v for k,v in self.options.items() if k != 'expected_handoff_sha256'}, **self.signing,
            expected_checkpoint_sha256=handoffs._sha(self.checkpoint), sequence=2,
            predecessor_sha256=accepted['accepted_sha256'])
        (self.output/'handoff.json').write_bytes(raw)
        with self.assertRaises(ValueError): package.restore(self.output, self.head, target,
            self.enrollment, self.policy, expected_accepted_sha256=accepted['accepted_sha256'],
            **(self.options | dict(expected_handoff_sha256=handoffs._sha(raw))))
        self.assertFalse(target.exists())

    def test_cli_create_accept_restore_and_fixed_errors(self):
        enrollment = self.root/'enrollment.json'
        policy = self.root/'publisher.json'
        policy.write_bytes(self.policy)
        handoff = self.root/'offer.json'
        handoff.write_bytes(self.handoff)
        handoff.chmod(0o600)
        common = [str(enrollment), '--policy', str(policy)]
        for key, value in self.options.items(): common.extend(['--'+key.replace('_', '-'), value])
        def call(args):
            stream = io.StringIO()
            with redirect_stdout(stream): self.assertEqual(package.main(args), 0)
            return __import__('json').loads(stream.getvalue())
        call(['create', str(self.database), *common, '--checkpoint', str(self.checkpoint_path),
              '--handoff', str(handoff), '--output', str(self.output)])
        accepted = call(['accept', str(self.output), *common, '--head', str(self.head), '--bootstrap'])
        call(['restore', str(self.output), *common, '--head', str(self.head),
              '--expected-accepted-sha256', accepted['accepted_sha256'], '--output', str(self.root/'restored.sqlite')])
        with redirect_stdout(io.StringIO()) as out, redirect_stderr(io.StringIO()) as err:
            self.assertEqual(package.main(['accept', str(self.output), *common,
                '--head', str(self.head), '--bootstrap']), 2)
        self.assertEqual(out.getvalue(), '')
        self.assertEqual(err.getvalue(), 'error: checkpoint package did not confirm success; preserve private state and independent pins\n')


if __name__ == '__main__': unittest.main()
