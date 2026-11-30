"""Check syntactic review, uncertainty preservation and native retained replay."""

import contextlib
import copy
import io
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

from engine.discovery import s3_policy_document as document
from engine.discovery import s3_policy_review as saved

ROOT = Path(__file__).resolve().parents[1]


class PolicyDocumentTests(unittest.TestCase):
    def setUp(self):
        self.inputs = [(ROOT / 'examples' / n).read_bytes() for n in
                       ('s3-list-buckets.json', 's3-policy-document.json', 's3-document-context.json')]

    def options(self, inputs=None):
        return dict(scope='synthetic', **{'expected_' + n + '_sha256': saved._digest(data)
                    for n, data in zip(document.INPUTS, self.inputs if inputs is None else inputs)})

    def review(self, value=None):
        inputs = list(self.inputs)
        if value is not None:
            inputs[1] = saved._canonical(value)
        return document.review_document(*inputs, **self.options(inputs))

    def test_conditions_and_denies_do_not_remove_allow_candidates(self):
        report = self.review()
        self.assertEqual(report['wildcard_principal_allow_records'], [1, 2])
        self.assertEqual(report['deny_records'], [3])
        self.assertEqual(report['manual_review_records'], [2, 3])
        original = json.loads(self.inputs[1])['Statement']
        self.assertEqual([r['statement'] for r in report['statements']], original)
        self.assertEqual(report['listing_reference']['bucket_record'], 2)
        self.assertFalse(report['authorization_evaluated'])
        self.assertFalse(report['effective_exposure_verified'])
        self.assertNotIn('finding_record', report)

    def test_single_statement_and_aws_array_wildcard(self):
        statement = json.loads(self.inputs[1])['Statement'][0]
        statement['Principal'] = {'AWS': ['123456789012', '*']}
        report = self.review({'Statement': statement})
        self.assertEqual(report['wildcard_principal_allow_records'], [1])
        statement['Principal'] = {'AWS': '123456789012'}
        self.assertEqual(self.review({'Statement': statement})['wildcard_principal_allow_records'], [])

    def test_negated_elements_and_unknown_fields_remain_in_manual_queue(self):
        statement = json.loads(self.inputs[1])['Statement'][0]
        for positive, negative in (('Principal', 'NotPrincipal'), ('Action', 'NotAction'),
                                  ('Resource', 'NotResource')):
            statement[negative] = statement.pop(positive)
        statement['FutureElement'] = {'kept': True}
        report = self.review({'Statement': statement})
        self.assertEqual(report['wildcard_principal_allow_records'], [])
        self.assertEqual(report['statements'][0]['statement'], statement)
        self.assertEqual(report['statements'][0]['manual_review_elements'],
                         ['FutureElement', 'NotAction', 'NotPrincipal', 'NotResource'])

    def test_resource_relations_are_textual_and_patterns_stay_manual(self):
        statement = json.loads(self.inputs[1])['Statement'][0]
        statement['Resource'] = ['*', 'arn:aws:s3:::fixture-audit-records',
            'arn:aws:s3:::fixture-audit-records/prefix/*', 'arn:aws:s3:::fixture-audit-records-other/*',
            'arn:aws:s3:::fixture-*/*', 'arn:aws:s3:::fixture-audit-records/${aws:username}/*']
        row = self.review({'Statement': statement})['statements'][0]
        self.assertEqual([r['relation'] for r in row['resource_relations']],
            ['all_resources_literal', 'selected_bucket_literal', 'selected_bucket_object_expression',
             'other_resource_literal', 'pattern_requires_review', 'pattern_requires_review'])
        self.assertIn('ResourcePattern', row['manual_review_elements'])

    def test_invalid_shapes_and_exclusive_pairs_reject(self):
        base = json.loads(self.inputs[1])['Statement'][0]
        invalid = [None, [], {'Statement': []}, {'Policy': '{}'}, {'Statement': [None]}]
        for changes in ({'Effect': 'allow'}, {'Principal': []}, {'Action': []}, {'Resource': 1},
                        {'Condition': {}}, {'Action': 's3:*', 'NotAction': 's3:GetObject'},
                        {'Sid': ['array']}, {'Principal': {'AWS': [True]}}, {'Action': 's3:\nGetObject'}):
            statement = copy.deepcopy(base); statement.update(changes)
            invalid.append({'Statement': statement})
        for value in invalid:
            with self.subTest(value=value), self.assertRaises((ValueError, TypeError)):
                inputs = list(self.inputs); inputs[1] = saved._canonical(value)
                document.review_document(*inputs, **self.options(inputs))

    def test_all_pins_are_checked_before_parse(self):
        for index in range(3):
            inputs = list(self.inputs); inputs[index] += b' '
            with self.subTest(index=index), patch.object(saved, '_json') as parser:
                with self.assertRaises(ValueError):
                    document.review_document(*inputs, **self.options())
                parser.assert_not_called()

    def test_bounds_duplicate_keys_and_nonfinite_numbers_reject(self):
        for data in (b'{"Statement":{},"Statement":{}}', b'{"Statement":NaN}',
                     b' ' * (document.DOCUMENT_LIMIT + 1),
                     saved._canonical({'Statement': [json.loads(self.inputs[1])['Statement'][0]] * 129})):
            inputs = list(self.inputs); inputs[1] = data
            with self.subTest(size=len(data)), self.assertRaises(ValueError):
                document.review_document(*inputs, **self.options(inputs))

    def test_matching_bucket_scope_and_aware_capture_required(self):
        for changes in ({'bucket': 'missing-bucket'}, {'scope': 'other'}, {'schema_version': True},
                        {'account': 'bad'}, {'captured_at': '2026-11-30'}, {'extra': 'field'}):
            inputs = list(self.inputs); value = json.loads(inputs[2]); value.update(changes)
            inputs[2] = saved._canonical(value)
            with self.subTest(changes=changes), self.assertRaises(ValueError):
                document.review_document(*inputs, **self.options(inputs))

    def test_full_report_replay_rejects_repinned_forgery_and_changed_original(self):
        report = self.review(); data = saved._canonical(report)
        self.assertEqual(document.verify_document(data, *self.inputs,
            expected_report_sha256=saved._digest(data), **self.options())['statement_count'], 3)
        report['wildcard_principal_allow_records'] = []
        forged = saved._canonical(report)
        with self.assertRaises(ValueError):
            document.verify_document(forged, *self.inputs,
                expected_report_sha256=saved._digest(forged), **self.options())
        inputs = list(self.inputs); inputs[1] += b'\n'
        with self.assertRaises(ValueError):
            document.verify_document(data, *inputs, expected_report_sha256=saved._digest(data),
                                     **self.options(inputs))

    def test_native_cli_retains_private_report_and_preserves_existing_output(self):
        with tempfile.TemporaryDirectory() as temporary:
            paths = [Path(temporary) / n for n in document.INPUTS]
            for path, data in zip(paths, self.inputs): path.write_bytes(data)
            output = Path(temporary) / 'review.json'
            args = [str(p) for p in paths] + ['--scope', 'synthetic']
            for n, data in zip(document.INPUTS, self.inputs):
                args += ['--expected-' + n + '-sha256', saved._digest(data)]
            with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
                self.assertEqual(document.main(['create', *args, '--output', str(output)]), 0)
                original = output.read_bytes()
                self.assertEqual(os.stat(output).st_mode & 0o777, 0o600)
                self.assertEqual(document.main(['verify', *args, '--report', str(output),
                    '--expected-report-sha256', saved._digest(original)]), 0)
                self.assertEqual(document.main(['create', *args, '--output', str(output)]), 2)
                self.assertEqual(output.read_bytes(), original)
                paths[1].unlink(); paths[1].symlink_to(paths[0])
                self.assertEqual(document.main(['verify', *args, '--report', str(output),
                    '--expected-report-sha256', saved._digest(original)]), 2)

    def test_public_demo_without_optional_packages_and_no_file_paths_in_stdout(self):
        for args in (['demo', 's3-document'], ['s3-document', 'demo']):
            result = subprocess.run([sys.executable, '-S', '-m', 'engine', *args], cwd=ROOT,
                                    capture_output=True, text=True, timeout=15)
            self.assertEqual(result.returncode, 0, result.stderr)
            report = json.loads(result.stdout)
            self.assertEqual(report['status'], 's3_policy_document_exercise_passed')
            self.assertEqual(report['changed_report'], 'rejected')
            self.assertEqual(report['wildcard_principal_allow_records'], [1, 2])
            self.assertNotIn('/tmp', result.stdout)


if __name__ == '__main__':
    unittest.main()
