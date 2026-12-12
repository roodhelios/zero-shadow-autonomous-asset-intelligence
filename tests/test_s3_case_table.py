"""A retained S3 case can reach a review table without extracting unchecked files."""

from contextlib import redirect_stderr, redirect_stdout
import csv
import hashlib
from io import StringIO
import json
import unittest
from unittest.mock import patch

from engine import s3_case_directory as workflow
from engine.discovery import s3_policy_review as policy
import test_s3_case_directory as case_fixtures


class CaseTableTests(unittest.TestCase):
    def setUp(self):
        self.fixture = case_fixtures.CaseDirectoryTests()
        self.fixture.setUp()
        self.addCleanup(self.fixture.doCleanups)
        self.created = self.fixture.retain()
        self.directory = self.fixture.output
        self.output = self.fixture.f.root/'review.csv'
        self.settings = dict(expected_receipt_sha256=self.created['receipt_sha256'],
            scope='synthetic', queue_as_of='2026-11-30', as_of='2026-12-01')

    def export(self, **changes):
        with patch('socket.socket', side_effect=AssertionError('network forbidden')):
            return workflow.export_table(self.directory, self.output, **(self.settings | changes))

    def test_native_table_without_separate_originals_preserves_complete_case(self):
        for path in self.fixture.f.inputs.iterdir(): path.unlink()
        self.fixture.f.inputs.rmdir()
        self.fixture.owners.unlink()
        before = {p.name:p.read_bytes() for p in self.directory.iterdir()}
        result = self.export()
        rows = list(csv.DictReader(StringIO(self.output.read_text())))
        self.assertEqual(result['status'], 's3_case_directory_table_exported')
        self.assertEqual((result['finding_row_count'], result['unassessed_asset_row_count']), (1,1))
        self.assertTrue(result['all_selected_originals_checked'])
        self.assertTrue(result['assessment_input_verified'])
        self.assertFalse(result['accepted_ownership'])
        self.assertFalse(result['effective_exposure_verified'])
        self.assertFalse(result['remediation_performed'])
        self.assertEqual(result['receipt_sha256'], self.settings['expected_receipt_sha256'])
        self.assertEqual(result['output_sha256'], hashlib.sha256(self.output.read_bytes()).hexdigest())
        self.assertEqual(self.output.stat().st_mode & 0o777, 0o600)
        self.assertEqual([r['row_kind'] for r in rows], ['finding','unassessed_asset'])
        receipt = policy._json(before['receipt.json'])
        self.assertTrue(all(r['database_sha256']==receipt['file_sha256']['assessment.sqlite'] for r in rows))
        self.assertTrue(all(r['review_as_of']=='2026-12-01' for r in rows))
        self.assertEqual(before, {p.name:p.read_bytes() for p in self.directory.iterdir()})

    def test_repeat_is_deterministic_and_new_date_can_equal_retained_queue_date(self):
        first = self.export(); data = self.output.read_bytes(); self.output.unlink()
        self.assertEqual(self.export(), first)
        self.assertEqual(self.output.read_bytes(), data)
        self.output.unlink()
        self.assertEqual(self.export(as_of='2026-11-30')['as_of'], '2026-11-30')

    def test_all_thirteen_artifacts_are_checked_before_table_interpretation(self):
        from database import inventory_assessment_table as table
        for path in self.directory.iterdir():
            before = path.read_bytes()
            path.write_bytes(before+b' ')
            with self.subTest(name=path.name), patch.object(table, 'export_table',
                    side_effect=AssertionError('table must not run')):
                with self.assertRaises(ValueError): self.export()
            path.write_bytes(before)
            self.assertFalse(self.output.exists())

    def test_repinning_edited_queue_does_not_skip_full_case_replay(self):
        queue = self.directory/'queues.json'
        document = policy._json(queue.read_bytes())
        document['assessment_queues']['queue_document']['queues']['assigned_item_count'] = 99
        queue.write_bytes(policy._canonical(document))
        receipt = self.directory/'receipt.json'
        document = policy._json(receipt.read_bytes())
        document['file_sha256']['queues.json'] = policy._digest(queue.read_bytes())
        receipt.write_bytes(policy._canonical(document))
        with self.assertRaises(ValueError): self.export(expected_receipt_sha256=policy._digest(receipt.read_bytes()))
        self.assertFalse(self.output.exists())

    def test_output_uses_same_captured_case_after_public_artifacts_change(self):
        reproduce = workflow._reproduce
        original = (self.directory/'s3-list-buckets.json').read_bytes()
        def change_after_replay(*args, **kwargs):
            result = reproduce(*args, **kwargs)
            (self.directory/'s3-list-buckets.json').write_bytes(b'changed after capture')
            (self.directory/'assessment.sqlite').write_bytes(b'changed after capture')
            return result
        with patch.object(workflow, '_reproduce', side_effect=change_after_replay):
            self.assertEqual(self.export()['finding_row_count'], 1)
        rows = list(csv.DictReader(StringIO(self.output.read_text())))
        self.assertTrue(all(r['original_export_sha256']==policy._digest(original) for r in rows))

    def test_pins_scope_dates_and_active_sidecars_reject_without_output(self):
        for changes in ({'expected_receipt_sha256':'0'*64}, {'scope':'owned'},
                {'queue_as_of':'2026-12-01'}, {'as_of':'2026-11-29'}, {'as_of':'20261201'}):
            with self.subTest(changes=changes), self.assertRaises(ValueError): self.export(**changes)
            self.assertFalse(self.output.exists())
        (self.directory/'assessment.sqlite-wal').write_bytes(b'')
        with self.assertRaises(ValueError): self.export()
        self.assertFalse(self.output.exists())

    def test_existing_outputs_and_closed_case_are_preserved(self):
        self.output.write_bytes(b'keep')
        with self.assertRaises(FileExistsError): self.export()
        self.assertEqual(self.output.read_bytes(), b'keep')
        self.output.unlink()
        alias = self.fixture.f.root/'case-alias'
        alias.symlink_to(self.directory, target_is_directory=True)
        for output in (self.directory/'new.csv', alias/'new.csv'):
            with self.assertRaises(ValueError):
                workflow.export_table(self.directory, output, **self.settings)
        self.assertEqual(len(list(self.directory.iterdir())), 13)

    def test_file_cli_and_temporary_demo_expose_counts_without_private_ids(self):
        args = ['table', str(self.directory), '--output', str(self.output)]
        for key, value in self.settings.items(): args += ['--'+key.replace('_','-'), value]
        out, error = StringIO(), StringIO()
        with redirect_stdout(out), redirect_stderr(error): self.assertEqual(workflow.main(args), 0)
        self.assertEqual(json.loads(out.getvalue())['finding_row_count'], 1)
        self.assertNotIn(str(self.fixture.f.root), out.getvalue()+error.getvalue())
        out, error = StringIO(), StringIO()
        with redirect_stdout(out), redirect_stderr(error): self.assertEqual(workflow.main(args), 2)
        self.assertEqual(out.getvalue(), '')
        self.assertNotIn(str(self.fixture.f.root), error.getvalue())
        demo = workflow.exercise()
        self.assertEqual((demo['table_finding_rows'], demo['table_unassessed_asset_rows']), (1,1))


if __name__=='__main__': unittest.main()
