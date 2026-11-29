"""Exercise complete S3 retention and refuse re-pinned inconsistent archives."""

import json
import os
from pathlib import Path
import shutil
import sqlite3
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

from database import s3_policy_archive as archive
from database.assessment_archive import _entry
from engine.demo_s3_policy_archive import prepare
from engine.discovery import s3_policy_review as policy

ROOT = Path(__file__).resolve().parents[1]


class S3PolicyArchiveTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory(); self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.original, self.inputs, self.options = prepare(self.root)
        self.path = self.root / 'archive.json'; self.output = self.root / 'restored'
        self.guard = patch('socket.socket', side_effect=AssertionError('network forbidden'))
        self.guard.start(); self.addCleanup(self.guard.stop)

    def create(self, **options):
        return archive.create_archive(self.original / 'assessment.sqlite', self.path, *self.inputs,
                                      **dict(self.options, **options))

    def pin(self):
        return policy._digest(self.path.read_bytes())

    def restore(self, **options):
        return archive.restore_archive(self.path, self.output,
            **dict(expected_sha256=self.pin(), scope='synthetic', **options))

    def alter(self, operation):
        value = json.loads(self.path.read_bytes()); operation(value)
        self.path.write_bytes(policy._canonical(value))

    def test_restore_exact_complete_inputs_after_originals_removed(self):
        before = {name: (self.original / name).read_bytes() for name in archive.FILES}
        self.create(); raw = self.path.read_bytes(); shutil.rmtree(self.original)
        result = self.restore()
        self.assertEqual((result['asset_count'], result['finding_count']), (2, 1))
        self.assertTrue(result['assessment_input_verified'])
        self.assertFalse(result['source_truth_verified']); self.assertFalse(result['archived_code_executed'])
        self.assertEqual(self.path.read_bytes(), raw)
        self.assertEqual(self.output.stat().st_mode & 0o777, 0o700)
        for name, content in before.items():
            self.assertEqual((self.output / name).read_bytes(), content)
            self.assertEqual((self.output / name).stat().st_mode & 0o777, 0o600)
        self.assertNotIn(str(self.root), json.dumps(result))

    def test_creation_pins_precede_parsing_and_database_reads(self):
        for field in ('listing', 'policy', 'context', 'report'):
            with patch.object(policy, '_json', side_effect=AssertionError('parse forbidden')):
                with patch.object(archive, '_closed_bytes', side_effect=AssertionError('database forbidden')):
                    with self.assertRaises(ValueError):
                        self.create(**{'expected_' + field + '_sha256': '0' * 64})
        self.assertFalse(self.path.exists())

    def test_selected_pin_before_archive_parse_and_wrong_scope(self):
        self.create()
        with patch.object(archive.json, 'loads', side_effect=AssertionError('parse forbidden')):
            with self.assertRaises(ValueError):
                archive.verify_archive(self.path, expected_sha256='0' * 64, scope='synthetic')
        with self.assertRaises(ValueError):
            archive.verify_archive(self.path, expected_sha256=self.pin(), scope='owned')
        self.assertFalse(self.output.exists())

    def test_rehashed_export_report_context_and_findings_cannot_bypass_replay(self):
        self.create(); saved = self.path.read_bytes()
        for name, data in (('listing.json', self.inputs[0] + b'\n'),
                           ('policy.json', b'{"PolicyStatus":{"IsPublic":false}}'),
                           ('context.json', self.inputs[2].replace(b'limited', b'internet')),
                           ('findings.jsonl', b'{}\n')):
            self.path.write_bytes(saved)
            self.alter(lambda d: d['entries'].update({name: _entry(data)}))
            with self.subTest(name=name), self.assertRaises(ValueError): self.restore()
            self.assertFalse(self.output.exists())
        self.path.write_bytes(saved)
        forged = json.loads(self.inputs[3]); forged['source_truth_verified'] = True
        self.alter(lambda d: d['entries'].update({'review.json': _entry(policy._canonical(forged))}))
        with self.assertRaises(ValueError): self.restore()

    def test_tampered_assessment_decisions_reject_even_with_new_entry_and_pin(self):
        self.create()
        source = self.original / 'assessment.sqlite'
        with sqlite3.connect(source) as connection:
            connection.execute('DROP TRIGGER remediation_plans_no_update')
            connection.execute('UPDATE remediation_plans SET risk_score=0')
        self.alter(lambda d: d['entries'].update({'assessment.sqlite': _entry(source.read_bytes())}))
        with self.assertRaises(ValueError): self.restore()
        self.assertFalse(self.output.exists())

    def test_exact_header_entries_and_trusted_source_snapshot_required(self):
        self.create(); saved = self.path.read_bytes(); first = 'source/' + archive.RUNTIME_FILES[0]
        changes = [lambda d: d.update(schema_version=True), lambda d: d.update(extra='x'),
            lambda d: d['model'].update(model_version=1), lambda d: d['entries'].pop('context.json'),
            lambda d: d['entries'].update({'../../outside': _entry(b'inert')}),
            lambda d: d['entries'].update({first: _entry(b'inert changed source')})]
        for change in changes:
            self.path.write_bytes(saved); self.alter(change)
            with self.assertRaises(ValueError): self.restore()
            self.assertFalse(self.output.exists())

    def test_strict_json_and_entry_types(self):
        self.create(); saved = self.path.read_bytes()
        for raw in (b'{"schema_version":1,"schema_version":1}', b'{"x":NaN}', b'[]', b'\xff'):
            self.path.write_bytes(raw)
            with self.assertRaises((ValueError, UnicodeError)): self.restore()
        for entry in (dict(_entry(b'x'), byte_count=True), dict(_entry(b'x'), bytes_b64='!!!!')):
            self.path.write_bytes(saved)
            self.alter(lambda d: d['entries'].update({'context.json': entry}))
            with self.assertRaises(ValueError): self.restore()

    def test_closed_private_archive_and_existing_output_checks(self):
        sidecar = Path(str(self.original / 'assessment.sqlite') + '-wal'); sidecar.touch()
        with self.assertRaises(ValueError): self.create()
        sidecar.unlink(); self.create(); saved = self.path.read_bytes()
        with self.assertRaises(ValueError): self.create()
        self.assertEqual(self.path.read_bytes(), saved)
        self.path.chmod(0o644)
        with self.assertRaises(ValueError): self.restore()
        self.path.chmod(0o600)
        alias = self.root / 'link.json'; alias.symlink_to(self.path)
        with self.assertRaises(OSError):
            archive.verify_archive(alias, expected_sha256=self.pin(), scope='synthetic')
        self.output.mkdir(mode=0o700); (self.output / 'keep').write_text('unchanged')
        with self.assertRaises(ValueError): self.restore()
        self.assertEqual((self.output / 'keep').read_text(), 'unchanged')

    def test_restore_publication_failure_cleans_only_created_files(self):
        self.create(); real = archive._publish; calls = 0
        def fail(path, data):
            nonlocal calls
            calls += 1
            if calls == 3: raise OSError('synthetic publication failure')
            return real(path, data)
        with patch.object(archive, '_publish', side_effect=fail):
            with self.assertRaises(OSError): self.restore()
        self.assertFalse(self.output.exists())
        self.assertFalse(list(self.root.glob('.assessment-backup-*')))
        self.assertTrue(self.path.exists())

    def test_archive_and_source_size_bounds(self):
        with patch.object(archive.archive, 'MAX_ARCHIVE_BYTES', 1):
            with self.assertRaises(ValueError): self.create()
        self.assertFalse(self.path.exists())
        self.create()
        with patch.object(archive.archive, 'MAX_SOURCE_BYTES', 1):
            with self.assertRaises(ValueError): self.restore()

    def test_trusted_minimal_checkout_can_restore_in_fresh_standard_library_process(self):
        self.create(); pin = self.pin(); before = (self.original / 'assessment.sqlite').read_bytes()
        shutil.rmtree(self.original)
        checkout = self.root / 'trusted'; checkout.mkdir(mode=0o700)
        for name in archive.RUNTIME_FILES:
            path = checkout / name; path.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(ROOT / name, path)
        result = subprocess.run([sys.executable, '-S', '-m', 'database.s3_policy_archive', 'restore',
            str(self.path), '--scope', 'synthetic', '--expected-sha256', pin, '--output', str(self.output)],
            cwd=checkout, env=dict(os.environ, PYTHONPATH=''), capture_output=True, text=True, timeout=30)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual((self.output / 'assessment.sqlite').read_bytes(), before)
        self.assertFalse(json.loads(result.stdout)['archived_code_executed'])

    def test_root_cli_create_verify_restore_and_redacted_failure(self):
        command = [sys.executable, '-S', '-m', 'engine', 's3-archive']
        args = ['create', str(self.original / 'assessment.sqlite'), '--scope', 'synthetic', '--output', str(self.path)]
        for name, path in zip(('listing', 'policy', 'context', 'report'), archive.FILES[1:5]):
            args += ['--' + name, str(self.original / path), '--expected-' + name + '-sha256', self.options['expected_' + name + '_sha256']]
        result = subprocess.run(command + args, cwd=ROOT, capture_output=True, text=True, timeout=30)
        self.assertEqual(result.returncode, 0, result.stderr)
        pin = json.loads(result.stdout)['archive_sha256']; shutil.rmtree(self.original)
        for operation in ('verify', 'restore'):
            args = [operation, str(self.path), '--scope', 'synthetic', '--expected-sha256', pin]
            if operation == 'restore': args += ['--output', str(self.output)]
            result = subprocess.run(command + args, cwd=ROOT, capture_output=True, text=True, timeout=30)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertTrue(json.loads(result.stdout)['assessment_input_verified'])
        result = subprocess.run(command + ['verify', str(self.path), '--scope', 'synthetic',
            '--expected-sha256', '0' * 64], cwd=ROOT, capture_output=True, text=True, timeout=30)
        self.assertEqual(result.returncode, 2); self.assertEqual(result.stdout, '')
        self.assertNotIn(str(self.root), result.stderr)


if __name__ == '__main__':
    unittest.main()
