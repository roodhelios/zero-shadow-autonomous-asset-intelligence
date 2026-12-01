"""Combined views remain claims and cannot manufacture or suppress findings."""

import contextlib
import copy
import io
import json
import os
import sqlite3
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

from engine.discovery import s3_capture_case as case
from engine.discovery import s3_access_review as access
from engine.discovery import s3_policy_document as document
from engine.discovery import s3_policy_review as policy

ROOT = Path(__file__).resolve().parents[1]


class CaptureCaseTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory(); self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name)
        self.inputs = self.root/'inputs'
        fixture = case.prepare_fixture(self.inputs)
        self.selection, self.originals = case.load_inputs(self.inputs/'selection.json',
            expected_selection_sha256=fixture['selection_sha256'], scope='synthetic')
        guard = patch('socket.socket', side_effect=AssertionError('network forbidden'))
        guard.start(); self.addCleanup(guard.stop)

    def review(self, originals=None, selection=None):
        return case.review_case(self.selection if selection is None else selection,
            self.originals if originals is None else originals, scope='synthetic',
            expected_selection_sha256=policy._digest(self.selection if selection is None else selection))

    def change(self, name, update):
        originals = dict(self.originals); value = policy._json(originals[name]); update(value)
        originals[name] = policy._canonical(value)
        selected = policy._json(self.selection); selected['input_sha256'][name] = policy._digest(originals[name])
        return originals, policy._canonical(selected)

    def test_complete_component_reports_and_finding_are_unchanged(self):
        result = self.review(); pins = result['selection']['input_sha256']
        native = access.review_access(*(self.originals[n] for n in access.INPUTS), scope='synthetic',
            **{'expected_'+n+'_sha256':pins[n] for n in access.INPUTS})
        self.assertEqual(result['access_review'], native)
        self.assertEqual(result['document_review']['statement_count'], 3)
        self.assertEqual(result['view_pair'], 'candidates_with_public_status')
        self.assertEqual(result['manual_attention'], [])
        self.assertTrue(result['finding_unchanged']); self.assertFalse(result['semantic_consistency_verified'])

    def test_nonpublic_status_keeps_document_candidates_without_creating_finding(self):
        originals, selected = self.change('policy', lambda v:v['PolicyStatus'].update(IsPublic=False))
        context = policy._json(originals['context']); context['finding'] = None
        originals['context'] = policy._canonical(context); selection = policy._json(selected)
        selection['input_sha256']['context'] = policy._digest(originals['context'])
        result = self.review(originals, policy._canonical(selection))
        self.assertEqual(result['view_pair'], 'candidates_with_nonpublic_status')
        self.assertEqual(result['manual_attention'][0]['statement_records'], [1, 2])
        self.assertIsNone(result['access_review']['policy_review']['finding_record'])
        self.assertEqual(result['document_review']['deny_records'], [3])

    def test_public_status_without_syntactic_candidate_preserves_original_finding(self):
        originals, selected = self.change('document', lambda v:[s.update(Principal={'AWS':'123456789012'}) for s in v['Statement']])
        result = self.review(originals, selected)
        self.assertEqual(result['view_pair'], 'no_candidates_with_public_status')
        self.assertEqual(len(result['manual_attention']), 1)
        self.assertIsNotNone(result['access_review']['policy_review']['finding_record'])

    def test_unknown_control_settings_remain_unknown(self):
        originals, selected = self.change('account_controls', lambda v:(v.clear(), v.update(
            collection_status='unknown', reason='not_collected')))
        result = self.review(originals, selected)
        self.assertIsNone(result['access_review']['combined_settings']['RestrictPublicBuckets']['combined_claim'])
        self.assertEqual(result['document_review']['wildcard_principal_allow_records'], [1, 2])

    def test_original_separate_fixture_dates_reproduce_cross_window_problem(self):
        originals = dict(self.originals)
        originals['document_context'] = (ROOT/'examples/s3-document-context.json').read_bytes()
        value = policy._json(self.selection); value['input_sha256']['document_context'] = policy._digest(originals['document_context'])
        # Each separate review remains valid; only the combined capture selection rejects.
        document.review_document(originals['listing'], originals['document'], originals['document_context'],
            scope='synthetic', expected_listing_sha256=value['input_sha256']['listing'],
            expected_document_sha256=value['input_sha256']['document'], expected_context_sha256=value['input_sha256']['document_context'])
        with self.assertRaises(ValueError): self.review(originals, policy._canonical(value))

    def test_window_and_skew_are_inclusive_at_microsecond_boundary(self):
        self.review()  # Status to account-control span equals the independently selected 120 seconds.
        originals, selected = self.change('document_context', lambda v:v.update(captured_at='2026-11-24T00:02:00.000001Z'))
        with self.assertRaises(ValueError): self.review(originals, selected)
        originals, selected = self.change('document_context', lambda v:v.update(captured_at='2026-11-23T23:59:59.999999Z'))
        with self.assertRaises(ValueError): self.review(originals, selected)
        originals, selected = self.change('document_context', lambda v:v.update(captured_at='2026-11-24T01:01:30+01:00'))
        self.review(originals, selected)

    def test_different_bucket_or_account_reject_even_when_individual_view_is_valid(self):
        for changes in ({'account':'999999999999'}, {'bucket':'fixture-research-archive'}):
            originals, selected = self.change('document_context', lambda v:v.update(changes))
            pins = policy._json(selected)['input_sha256']
            document.review_document(originals['listing'], originals['document'], originals['document_context'],
                scope='synthetic', expected_listing_sha256=pins['listing'],
                expected_document_sha256=pins['document'], expected_context_sha256=pins['document_context'])
            with self.assertRaises(ValueError): self.review(originals, selected)

    def test_all_eight_original_pins_precede_component_parsing(self):
        for name in case.FILES:
            originals = dict(self.originals); originals[name] += b' '
            with self.subTest(name=name), patch.object(access, 'review_access', side_effect=AssertionError('must not parse')):
                with self.assertRaises(ValueError): self.review(originals)

    def test_selection_schema_scope_paths_and_timestamp_precision_reject(self):
        for changes in ({'schema_version':True}, {'scope':'other'}, {'maximum_skew_seconds':True},
                        {'maximum_skew_seconds':-1}, {'window_start':'2026-11-24'},
                        {'window_end':'2026-11-23T00:00:00Z'}, {'window_end':'2026-11-26T00:00:00Z'},
                        {'window_start':'2026-11-24T00:00:00.0000001Z'},
                        {'window_start':'2026-11-24T00:00:00+01:99'}, {'path':'../../private'}):
            value = policy._json(self.selection); value.update(changes)
            with self.subTest(changes=changes), self.assertRaises(ValueError): self.review(selection=policy._canonical(value))
        value = policy._json(self.selection); value['input_sha256']['../../private'] = '0'*64
        with self.assertRaises(ValueError): self.review(selection=policy._canonical(value))

    def test_complete_report_replay_rejects_repinned_forgery(self):
        result = self.review(); data = policy._canonical(result)
        options = dict(expected_selection_sha256=policy._digest(self.selection), scope='synthetic')
        self.assertEqual(case.verify_case(data, self.selection, self.originals,
            expected_report_sha256=policy._digest(data), **options)['finding_count'], 1)
        for key in ('capture_claims', 'manual_attention', 'document_review', 'access_review'):
            forged = copy.deepcopy(result); forged[key] = {}
            raw = policy._canonical(forged)
            with self.subTest(key=key), self.assertRaises(ValueError):
                case.verify_case(raw, self.selection, self.originals,
                    expected_report_sha256=policy._digest(raw), **options)

    def test_private_fixture_collision_and_partial_publication_cleanup(self):
        self.assertEqual(os.stat(self.inputs).st_mode & 0o777, 0o700)
        self.assertEqual(len(list(self.inputs.iterdir())), 9)
        self.assertTrue(all(os.stat(p).st_mode & 0o777 == 0o600 for p in self.inputs.iterdir()))
        with self.assertRaises(FileExistsError): case.prepare_fixture(self.inputs)
        output = self.root/'partial'; publish = policy._publish
        def fail(path, data):
            if path.name == 's3-policy-status.json': raise OSError('synthetic publication failure')
            return publish(path, data)
        with patch.object(policy, '_publish', fail):
            with self.assertRaises(OSError): case.prepare_fixture(output)
        self.assertFalse(output.exists()); self.assertEqual(len(list(self.inputs.iterdir())), 9)

    def test_load_requires_selection_pin_before_files_and_rejects_linked_originals(self):
        with patch.object(policy, '_json', side_effect=AssertionError('must not parse')):
            with self.assertRaises(ValueError): case.load_inputs(self.inputs/'selection.json',
                expected_selection_sha256='0'*64, scope='synthetic')
        path = self.inputs/case.FILES['document']; data = path.read_bytes(); path.unlink()
        other = self.root/'other'; other.write_bytes(data); path.symlink_to(other)
        with self.assertRaises(OSError): case.load_inputs(self.inputs/'selection.json',
            expected_selection_sha256=policy._digest(self.selection), scope='synthetic')

    def test_actual_cli_retention_replay_and_fixed_failure(self):
        output = self.root/'case.json'; common = [str(self.inputs/'selection.json'), '--scope','synthetic',
            '--expected-selection-sha256',policy._digest(self.selection)]
        with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
            self.assertEqual(case.main(['create',*common,'--output',str(output)]), 0)
            original = output.read_bytes()
            self.assertEqual(case.main(['verify',*common,str(output),'--expected-report-sha256',policy._digest(original)]), 0)
            self.assertEqual(case.main(['create',*common,'--output',str(output)]), 2)
            self.assertEqual(output.read_bytes(), original)
            self.assertEqual(os.stat(output).st_mode & 0o777, 0o600)

    def test_public_root_demo_runs_native_sqlite_without_optional_packages(self):
        result = subprocess.run([sys.executable,'-S','-m','engine','demo','s3-case'], cwd=ROOT,
                                capture_output=True,text=True,timeout=30)
        self.assertEqual(result.returncode, 0, result.stderr)
        report = json.loads(result.stdout)
        self.assertEqual(report['status'], 's3_capture_case_exercise_passed')
        self.assertTrue(report['assessment_input_verified'])
        self.assertEqual(report['cross_window_document'], 'rejected')
        self.assertEqual(report['findings_suppressed'], 0)

    def test_demo_database_failure_is_sanitized_without_success_stdout(self):
        output, errors = io.StringIO(), io.StringIO()
        with patch('engine.demo_s3_capture_case.exercise', side_effect=sqlite3.OperationalError('private synthetic path')):
            with contextlib.redirect_stdout(output), contextlib.redirect_stderr(errors):
                self.assertEqual(case.main(['demo']), 2)
        self.assertEqual(output.getvalue(), '')
        self.assertNotIn('private synthetic path', errors.getvalue())


if __name__ == '__main__':
    unittest.main()
