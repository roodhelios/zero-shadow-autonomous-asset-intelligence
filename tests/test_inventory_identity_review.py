"""Native identity review preserves source row order and existing assessment contracts."""

from contextlib import redirect_stderr, redirect_stdout
from datetime import date, datetime, timezone
import hashlib
from io import StringIO
import json
import os
from pathlib import Path
import sqlite3
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

from database import inventory_identity_review as review
from database.inventory_assessment_cli import retain_assessment
from database.inventory_cli import store_export
from tests.test_assessment_queue_export import ROOT, EXAMPLES


@unittest.skipUnless(os.name == 'posix', 'private evidence requires POSIX')
class IdentityReviewTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.original = (EXAMPLES / 'osquery-system-info-identity-review.json').read_bytes()
        source = self.root / 'original.json'
        source.write_bytes(self.original)
        discovery = self.root / 'discovery.sqlite'
        self.database = self.root / 'assessment.sqlite'
        self.output = self.root / 'review.json'
        store_export(source, discovery, scope='synthetic', observed_at=datetime(2026, 10, 23, tzinfo=timezone.utc))
        retain_assessment(discovery, (EXAMPLES / 'inventory-findings.jsonl').read_bytes(),
            (EXAMPLES / 'ownership-directory.json').read_bytes(), self.database, as_of=date(2026, 10, 23),
            assessed_at=datetime(2026, 10, 23, 1, tzinfo=timezone.utc), export_data=self.original)
        discovery.unlink()
        self.before = self.database.read_bytes()
        self.pin = hashlib.sha256(self.before).hexdigest()
        self.source = source

    def build(self, **changes):
        with patch('socket.socket', side_effect=AssertionError('network forbidden')):
            return review.review_identity(self.database, self.original,
                **(dict(expected_database_sha256=self.pin) | changes))

    def test_original_row_links_survive_uuid_sort_and_existing_fqdn_merge(self):
        result = self.build()
        shared = next(item for item in result['fqdn_groups'] if item['status'] == 'multiple_uuid_claims')
        self.assertEqual(shared['hostname'], 'shared.example.test')
        self.assertEqual(shared['distinct_uuid_count'], 2)
        self.assertEqual(len(shared['retained_asset_ids']), 1)
        self.assertEqual([item['original_row'] for item in shared['references']], [2, 3])
        rows = json.loads(self.original)
        for group in result['fqdn_groups']:
            for item in group['references']:
                row = rows[item['original_row'] - 1]
                self.assertEqual(item['source_record_id'], row['uuid'])
                encoded = json.dumps(row, sort_keys=True, separators=(',', ':'), ensure_ascii=True, allow_nan=False).encode()
                self.assertEqual(item['parsed_row_sha256'], hashlib.sha256(encoded).hexdigest())
        self.assertEqual(result['linked_row_count'], 4)
        self.assertEqual(result['inventory_asset_count'], 3)
        self.assertEqual(result['short_hostname_not_compared_count'], 1)
        self.assertEqual(result['not_compared'][0]['original_row'], 4)
        self.assertEqual(result['not_compared'][0]['status'], 'short_hostname_not_compared')
        for field in ('source_identity_verified', 'physical_identity_verified', 'correlation_changed', 'automatic_action'):
            self.assertFalse(result[field])
        self.assertEqual(result, self.build())
        self.assertEqual(self.database.read_bytes(), self.before)

    def test_independent_pin_precedes_sql_and_full_replay_precedes_grouping(self):
        with patch.object(review, 'verify_assessment', side_effect=AssertionError('must not reach SQL')):
            for pin in ('bad', '0' * 64, self.pin.upper(), None):
                with self.assertRaises(ValueError):
                    self.build(expected_database_sha256=pin)
        with self.assertRaises(ValueError):
            review.review_identity(self.database, self.original + b' ', expected_database_sha256=self.pin)
        # The shared FQDN is unassessed. A changed decision on another asset must still reject.
        with sqlite3.connect(self.database) as connection:
            connection.execute('DROP TRIGGER remediation_plans_no_update')
            connection.execute("UPDATE remediation_plans SET priority='P3'")
        with self.assertRaises(ValueError):
            self.build(expected_database_sha256=hashlib.sha256(self.database.read_bytes()).hexdigest())

    def test_new_private_output_and_aggregate_only_stdout(self):
        command = [sys.executable, '-S', '-m', 'engine', 'inventory', 'identity-review', 'create',
            str(self.database), '--export', str(self.source), '--expected-database-sha256', self.pin,
            '--output', str(self.output)]
        child = subprocess.run(command, cwd=ROOT, capture_output=True, text=True, timeout=30)
        self.assertEqual(child.returncode, 0, child.stderr)
        summary = json.loads(child.stdout)
        self.assertEqual(summary['multiple_uuid_group_count'], 1)
        self.assertEqual(summary['output_sha256'], hashlib.sha256(self.output.read_bytes()).hexdigest())
        self.assertEqual(json.loads(self.output.read_text()), self.build())
        self.assertEqual(self.output.stat().st_mode & 0o777, 0o600)
        for omitted in ('shared.example.test', 'aaaaaaaa-bbbb', 'asset-', str(self.root)):
            self.assertNotIn(omitted, child.stdout)

    def test_existing_file_symlink_bounds_and_active_database_reject(self):
        self.output.write_bytes(b'prior')
        with self.assertRaises(FileExistsError):
            review.export_review(self.database, self.original, self.output, expected_database_sha256=self.pin)
        self.assertEqual(self.output.read_bytes(), b'prior')
        self.output.unlink()
        self.output.symlink_to(self.database)
        with self.assertRaises(FileExistsError):
            review.export_review(self.database, self.original, self.output, expected_database_sha256=self.pin)
        self.assertEqual(self.database.read_bytes(), self.before)
        self.output.unlink()
        with patch.object(review, 'MAX_REPORT_BYTES', 1), self.assertRaises(ValueError):
            review.export_review(self.database, self.original, self.output, expected_database_sha256=self.pin)
        self.assertFalse(self.output.exists())
        Path(str(self.database) + '-wal').write_bytes(b'')
        with self.assertRaises(ValueError):
            self.build()

    def test_unsupported_source_fails_instead_of_claiming_no_issues(self):
        # Isolate source dispatch after replay. Real S3 replay is covered separately.
        from database.inventory_export_cli import export_inventory
        inventory = export_inventory(self.database, export_data=self.original)
        inventory['import_reconciliation']['receipt']['source'] = 'aws-s3-export'
        with patch.object(review, 'export_inventory', return_value=inventory), self.assertRaises(ValueError):
            self.build()

    def test_native_fixed_demo_and_sanitized_failure(self):
        child = subprocess.run([sys.executable, '-S', '-m', 'engine', 'inventory', 'identity-review', 'demo'],
            cwd=ROOT, capture_output=True, text=True, timeout=30)
        self.assertEqual(child.returncode, 0, child.stderr)
        result = json.loads(child.stdout)
        self.assertEqual(result['status'], 'identity_review_exercise_passed')
        self.assertEqual(result['changed_export'], 'rejected')
        with redirect_stdout(StringIO()) as out, redirect_stderr(StringIO()) as err:
            code = review.main(['create', str(self.database), '--export', str(self.source),
                '--expected-database-sha256', '0' * 64, '--output', str(self.output)])
        self.assertEqual(code, 2)
        self.assertEqual(out.getvalue(), '')
        self.assertNotIn(str(self.root), err.getvalue())


if __name__ == '__main__':
    unittest.main()
