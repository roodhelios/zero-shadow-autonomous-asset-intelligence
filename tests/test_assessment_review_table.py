"""Dated tables retain all reviewed work and explicit unassessed asset rows."""

from contextlib import redirect_stderr, redirect_stdout
import csv
from datetime import date, datetime, timezone
import hashlib
import io
import json
import os
from pathlib import Path
import sqlite3
import unittest
from unittest.mock import patch

from database import inventory_assessment_table as table
from database.inventory_assessment_cli import retain_assessment
from database.inventory_cli import store_export
from engine.__main__ import main as engine_main
from tests import test_assessment_queue_export as fixtures


@unittest.skipUnless(os.name == 'posix', 'private evidence requires POSIX')
class AssessmentReviewTableTests(unittest.TestCase):
    def setUp(self):
        fixtures.AssessmentQueueTests.setUp(self)
        self.output = self.root/'review.csv'

    def export(self, **changes):
        with patch('socket.socket', side_effect=AssertionError('network forbidden')):
            return table.export_table(self.database, self.original.read_bytes(), self.output,
                **(dict(expected_database_sha256=self.pin, as_of=date(2026, 11, 15)) | changes))

    def rows(self):
        return list(csv.DictReader(io.StringIO(self.output.read_text())))

    def retain(self, records):
        discovery = self.root/'new-discovery.sqlite'
        store_export(self.original, discovery, scope='synthetic',
            observed_at=datetime(2026, 10, 23, tzinfo=timezone.utc))
        self.database = self.root/'custom.sqlite'
        retain_assessment(discovery, ('\n'.join(json.dumps(r) for r in records)+'\n').encode(),
            (fixtures.EXAMPLES/'ownership-directory.json').read_bytes(), self.database,
            as_of=date(2026, 10, 23), assessed_at=datetime(2026, 10, 23, 1, tzinfo=timezone.utc),
            export_data=self.original.read_bytes())
        discovery.unlink()
        self.before = self.database.read_bytes()
        self.pin = hashlib.sha256(self.before).hexdigest()

    def test_complete_native_csv_has_lineage_and_unassessed_asset(self):
        result = self.export()
        rows = self.rows()
        self.assertEqual(result['finding_row_count'], 1)
        self.assertEqual(result['unassessed_asset_row_count'], 1)
        self.assertEqual(result['changed_item_count'], 1)
        self.assertFalse(result['accepted_ownership'])
        self.assertFalse(result['remediation_performed'])
        self.assertEqual(len(rows), 2)
        first, unassessed = rows
        self.assertEqual(first['row_kind'], 'finding')
        self.assertEqual(first['current_priority'], 'P0')
        self.assertEqual(first['previous_priority'], 'P0')
        self.assertEqual(first['previous_overdue'], 'false')
        self.assertEqual(first['overdue'], 'true')
        self.assertEqual(first['date_changed'], 'true')
        self.assertEqual(first['routing_status'], 'resolved')
        self.assertTrue(json.loads(first['risk_factors_json']))
        self.assertTrue(json.loads(first['proposed_actions_json']))
        self.assertEqual(unassessed['row_kind'], 'unassessed_asset')
        for field in ('finding_id', 'risk_score', 'current_priority', 'proposed_team_id'):
            self.assertEqual(unassessed[field], '')
        self.assertIn('Not evidence', unassessed['limitations'])
        for row in rows:
            self.assertEqual(row['database_sha256'], self.pin)
            self.assertEqual(row['original_export_sha256'], hashlib.sha256(self.original.read_bytes()).hexdigest())
            self.assertEqual(row['claimed_scope'], 'synthetic')
            self.assertEqual(set(row), set(table.COLUMNS))
        self.assertNotEqual(first['asset_id'], unassessed['asset_id'])
        self.assertEqual(self.database.read_bytes(), self.before)
        self.assertEqual(self.output.stat().st_mode & 0o777, 0o600)
        self.assertEqual(result['output_sha256'], hashlib.sha256(self.output.read_bytes()).hexdigest())
        self.assertNotIn('hostname', table.COLUMNS)
        self.assertNotIn('address', table.COLUMNS)

    def test_same_inputs_produce_identical_csv_and_same_date_is_unchanged(self):
        first = self.export()
        data = self.output.read_bytes()
        self.output.unlink()
        self.assertEqual(self.export(), first)
        self.assertEqual(self.output.read_bytes(), data)
        self.output.unlink()
        self.export(as_of=date(2026, 10, 23))
        self.assertEqual(self.rows()[0]['date_changed'], 'false')
        self.assertEqual(self.rows()[0]['previous_overdue'], 'false')

    def test_pin_precedes_sql_and_no_output_on_bad_pin(self):
        with patch.object(table, 'build_queues', side_effect=AssertionError('must not query')):
            for pin in ('invalid', '0'*64):
                with self.assertRaises(ValueError):
                    self.export(expected_database_sha256=pin)
        self.assertFalse(self.output.exists())

    def test_original_and_decisions_must_reproduce_even_after_database_repin(self):
        with self.assertRaises(ValueError):
            table.export_table(self.database, self.original.read_bytes()+b'\n', self.output,
                expected_database_sha256=self.pin, as_of=date(2026, 11, 15))
        with sqlite3.connect(self.database) as db:
            db.execute('DROP TRIGGER remediation_plans_no_update')
            db.execute("UPDATE remediation_plans SET priority='P3'")
        self.pin = hashlib.sha256(self.database.read_bytes()).hexdigest()
        with self.assertRaises(ValueError):
            self.export()
        self.assertFalse(self.output.exists())

    def test_public_database_mutation_after_capture_cannot_change_table(self):
        original = table.build_queues
        def mutate(*args, **kwargs):
            self.database.write_bytes(b'changed after capture')
            return original(*args, **kwargs)
        with patch.object(table, 'build_queues', side_effect=mutate):
            self.assertEqual(self.export()['finding_row_count'], 1)
        self.assertEqual(self.rows()[0]['database_sha256'], self.pin)

    def test_unmatched_ambiguous_and_multiple_findings_stay_visible(self):
        base = json.loads((fixtures.EXAMPLES/'inventory-findings.jsonl').read_text())
        second = json.loads(json.dumps(base))
        second['finding']['finding_id'] = 'second-finding'
        second['asset_tags'] = {}
        third = json.loads(json.dumps(base))
        third['finding']['finding_id'] = 'third-finding'
        third['asset_tags'] = {'owner_group':'cloud-platform', 'exposure':'internet'}
        self.retain([base, second, third])
        result = self.export()
        self.assertEqual(result['finding_row_count'], 3)
        self.assertEqual(result['unassessed_asset_row_count'], 1)
        rows = self.rows()[:3]
        self.assertEqual(len({r['finding_id'] for r in rows}), 3)
        self.assertIn('unmatched', {r['routing_status'] for r in rows})
        ambiguous = next(row for row in rows if row['routing_status'] == 'ambiguous')
        self.assertEqual(len(json.loads(ambiguous['candidate_teams_json'])), 2)
        for row in rows:
            if row['routing_status'] != 'resolved':
                self.assertEqual(row['proposed_team_id'], '')
        self.assertEqual(rows, sorted(rows, key=lambda r: (r['current_priority'], r['due_date'], r['finding_id'])))

    def test_formula_like_identifier_is_display_text_and_controls_do_not_split_records(self):
        record = json.loads((fixtures.EXAMPLES/'inventory-findings.jsonl').read_text())
        record['finding']['finding_id'] = '=1+1\nfixture'
        self.retain([record])
        self.export()
        self.assertEqual(self.rows()[0]['finding_id'], "'=1+1\\u000afixture")
        self.assertEqual(len(self.output.read_text().splitlines()), 3)

    def test_saved_s3_inventory_reaches_same_verified_table(self):
        source = fixtures.EXAMPLES/'s3-list-buckets.json'
        discovery = self.root/'s3-discovery.sqlite'
        assessed = self.root/'s3-assessed.sqlite'
        store_export(source, discovery, scope='synthetic', source_format='s3', account='123456789012',
            observed_at=datetime(2026, 10, 23, tzinfo=timezone.utc))
        from database.inventory_export_cli import export_inventory
        assets = export_inventory(discovery, export_data=source.read_bytes())['assets']
        record = json.loads((fixtures.EXAMPLES/'inventory-findings.jsonl').read_text())
        record['finding']['asset_id'] = assets[0]['asset']['asset_id']
        retain_assessment(discovery, (json.dumps(record)+'\n').encode(),
            (fixtures.EXAMPLES/'ownership-directory.json').read_bytes(), assessed,
            as_of=date(2026, 10, 23), assessed_at=datetime(2026, 10, 23, 1, tzinfo=timezone.utc),
            export_data=source.read_bytes())
        discovery.unlink()
        before = assessed.read_bytes()
        result = table.export_table(assessed, source.read_bytes(), self.output,
            expected_database_sha256=hashlib.sha256(before).hexdigest(), as_of=date(2026, 11, 15))
        self.assertEqual(result['finding_row_count'], 1)
        self.assertEqual(result['unassessed_asset_row_count'], 1)
        self.assertEqual(assessed.read_bytes(), before)

    def test_missing_model_and_active_sidecar_reject(self):
        sidecar = Path(str(self.database)+'-wal')
        sidecar.write_bytes(b'active')
        with self.assertRaises(ValueError): self.export()
        sidecar.unlink()
        with sqlite3.connect(self.database) as db:
            db.execute('DROP TABLE inventory_assessment_model')
        self.pin = hashlib.sha256(self.database.read_bytes()).hexdigest()
        with self.assertRaises(ValueError): self.export()
        self.assertFalse(self.output.exists())

    def test_earlier_date_and_output_bound_reject_without_publication(self):
        with self.assertRaises(ValueError): self.export(as_of=date(2026, 10, 22))
        with patch.object(table, 'MAX_TABLE_BYTES', 100):
            with self.assertRaises(ValueError): self.export()
        self.assertFalse(self.output.exists())

    def test_existing_destination_is_preserved_and_cli_hides_private_inputs(self):
        args = ['inventory', 'queue-table', str(self.database), '--export', str(self.original),
            '--expected-database-sha256', self.pin, '--as-of', '2026-11-15', '--output', str(self.output)]
        with redirect_stdout(io.StringIO()) as output, redirect_stderr(io.StringIO()) as error:
            self.assertEqual(engine_main(args), 0)
        self.assertEqual(json.loads(output.getvalue())['status'], 'assessment_review_table_exported')
        self.assertNotIn(str(self.root), output.getvalue()+error.getvalue())
        saved = self.output.read_bytes()
        with redirect_stdout(io.StringIO()) as output, redirect_stderr(io.StringIO()) as error:
            self.assertEqual(engine_main(args), 2)
        self.assertEqual(output.getvalue(), '')
        self.assertNotIn(str(self.root), error.getvalue())
        self.assertEqual(self.output.read_bytes(), saved)


class CellPresentationTests(unittest.TestCase):
    def test_utf8_byte_budget_counts_multibyte_cells(self):
        with patch.object(table, 'MAX_TABLE_BYTES', 3):
            stream = table._CsvBuffer()
            stream.write('\u00e9')
            with self.assertRaises(ValueError): stream.write('\u00e9')
            self.assertEqual(stream.getvalue(), '\u00e9')

    def test_formula_prefixes_and_control_escapes(self):
        for value in ('=1', '+1', '-1', '@name', '  =1', '\ttext', '\rtext', '\ntext'):
            with self.subTest(value=value): self.assertTrue(table._cell(value).startswith("'"))
        self.assertEqual(table._cell('plain,"quoted"'), 'plain,"quoted"')
        self.assertEqual(table._cell('first\nsecond'), 'first\\u000asecond')
        self.assertEqual(table._cell(None), '')
        self.assertEqual(table._cell(False), 'false')


if __name__ == '__main__':
    unittest.main()
