"""Supplied hypotheses cannot hide original rows or mutate retained assessment evidence."""

from contextlib import redirect_stderr, redirect_stdout
from io import StringIO
import json
import os
from pathlib import Path
import sqlite3
import subprocess
import sys
import unittest
from unittest.mock import patch

from database import inventory_identity_responses as responses
from tests import test_inventory_identity_review as fixture


@unittest.skipUnless(os.name == 'posix', 'private retained evidence requires POSIX')
class ResponseTests(unittest.TestCase):
    def setUp(self):
        fixture.IdentityReviewTests.setUp(self)
        self.template = responses.prepare(self.database, self.original, expected_database_sha256=self.pin)
        self.template['responses'][0].update(reviewer_ref='synthetic-reviewer', note='Synthetic request for recollection.',
            disposition='request_recollection')

    def build(self, document=None, **changes):
        data = responses._json(self.template if document is None else document)
        with patch('socket.socket', side_effect=AssertionError('network forbidden')):
            return responses.reconcile(self.database, self.original, data,
                **(dict(expected_database_sha256=self.pin, expected_response_sha256=responses._digest(data)) | changes))

    def test_complete_group_annotation_preserves_all_original_identity_claims(self):
        result = self.build()
        self.assertEqual(result['responded_group_count'], 1)
        self.assertEqual(result['groups'][0]['original_rows'], [2, 3])
        self.assertEqual(result['groups'][0]['response_status'], 'supplied_hypothesis')
        self.assertEqual(result['identity_review']['linked_row_count'], 4)
        self.assertEqual(result['identity_review']['short_hostname_not_compared_count'], 1)
        self.assertEqual(result['groups'][0]['distinct_uuid_count'], 2)
        self.assertEqual(len(result['groups'][0]['retained_asset_ids']), 1)
        self.assertEqual(self.database.read_bytes(), self.before)
        for field in ('reviewer_identity_verified', 'source_truth_verified', 'correlation_changed', 'automatic_action'):
            self.assertFalse(result[field])
        self.assertEqual(result, self.build())

    def test_omitted_and_unedited_template_groups_are_not_marked_reviewed(self):
        result = self.build(dict(self.template, responses=[]))
        self.assertEqual((result['responded_group_count'], result['awaiting_response_count']), (0, 1))
        self.assertEqual(result['groups'][0]['response_status'], 'awaiting_response')
        self.assertIsNone(result['groups'][0]['response'])
        untouched = responses.prepare(self.database, self.original, expected_database_sha256=self.pin)
        with self.assertRaises(ValueError):
            self.build(untouched)

    def test_partial_wrong_duplicate_and_boolean_rows_reject(self):
        for rows in ([2], [2, 4], [3, 2], [2, 2], [True, 3]):
            document = json.loads(responses._json(self.template)); document['responses'][0]['original_rows'] = rows
            with self.subTest(rows=rows), self.assertRaises(ValueError):
                self.build(document)
        for field, value in (('hostname', 'checkout.example.test'), ('disposition', 'verified_same_host'),
                ('reviewer_ref', 'not a label'), ('note', ''), ('note', '\x00'), ('note', 'x' * 2049)):
            document = json.loads(responses._json(self.template)); document['responses'][0][field] = value
            with self.subTest(field=field), self.assertRaises(ValueError):
                self.build(document)
        document = dict(self.template, responses=self.template['responses'] * 2)
        with self.assertRaises(ValueError):
            self.build(document)

    def test_response_pin_and_complete_assessment_replay_are_required(self):
        with patch.object(responses, '_identity', side_effect=AssertionError('must not read SQL')):
            with self.assertRaises(ValueError):
                self.build(expected_response_sha256='0' * 64)
        for field in ('database_sha256', 'original_export_sha256', 'identity_review_sha256'):
            with self.assertRaises(ValueError):
                self.build(dict(self.template, **{field:'0' * 64}))
        with sqlite3.connect(self.database) as connection:
            connection.execute('DROP TRIGGER remediation_plans_no_update')
            connection.execute("UPDATE remediation_plans SET priority='P3'")
        with self.assertRaises(ValueError):
            self.build(expected_database_sha256=responses._digest(self.database.read_bytes()))

    def test_cli_prepare_create_verify_and_repinned_report_tampering(self):
        template = self.root / 'template.json'; response_path = self.root / 'responses.json'; report = self.root / 'review.json'
        base = [str(self.database), '--export', str(self.source), '--expected-database-sha256', self.pin]
        with redirect_stdout(StringIO()):
            self.assertEqual(responses.main(['prepare', *base, '--output', str(template)]), 0)
        prepared = json.loads(template.read_bytes()); prepared['responses'][0].update(self.template['responses'][0])
        response_path.write_bytes(responses._json(prepared)); pin = responses._digest(response_path.read_bytes())
        options = [*base, '--responses', str(response_path), '--expected-response-sha256', pin, '--output', str(report)]
        with redirect_stdout(StringIO()) as stdout:
            self.assertEqual(responses.main(['create', *options]), 0)
        self.assertNotIn('synthetic-reviewer', stdout.getvalue()); self.assertNotIn('shared.example.test', stdout.getvalue())
        self.assertEqual(report.stat().st_mode & 0o777, 0o600)
        with redirect_stdout(StringIO()):
            self.assertEqual(responses.main(['verify', *options, '--expected-report-sha256', responses._digest(report.read_bytes())]), 0)
        altered = json.loads(report.read_bytes()); altered['reviewer_identity_verified'] = True
        report.write_bytes(responses._json(altered) + b'\n')
        with redirect_stdout(StringIO()) as out, redirect_stderr(StringIO()) as err:
            self.assertEqual(responses.main(['verify', *options, '--expected-report-sha256', responses._digest(report.read_bytes())]), 2)
        self.assertEqual(out.getvalue(), ''); self.assertNotIn(str(self.root), err.getvalue())
        with redirect_stdout(StringIO()), redirect_stderr(StringIO()):
            self.assertEqual(responses.main(['create', *options]), 2)
        self.assertEqual(json.loads(report.read_bytes()), altered)

    def test_real_root_demo_and_input_size_symlink_boundaries(self):
        child = subprocess.run([sys.executable, '-S', '-m', 'engine', 'inventory', 'identity-responses', 'demo'],
            capture_output=True, text=True, cwd=fixture.ROOT, timeout=30)
        self.assertEqual(child.returncode, 0, child.stderr)
        self.assertEqual(json.loads(child.stdout)['status'], 'identity_response_exercise_passed')
        link = self.root / 'link'; link.symlink_to(self.database)
        with self.assertRaises(OSError):
            responses._read_data(link, 1024)
        with self.assertRaises(ValueError):
            responses._read_data(self.source, 1)
        with patch.object(responses, 'MAX_REPORT_BYTES', 1), self.assertRaises(ValueError):
            responses._publish_json(self.root / 'too-large', self.build(), responses.MAX_REPORT_BYTES)
        self.assertFalse((self.root / 'too-large').exists())


if __name__ == '__main__':
    unittest.main()
