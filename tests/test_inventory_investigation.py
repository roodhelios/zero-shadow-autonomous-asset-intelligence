"""Native retained evidence reaches a selected, inert offline investigation page."""

from contextlib import redirect_stderr, redirect_stdout
import csv
from datetime import date, datetime, timezone
import hashlib
from html.parser import HTMLParser
import io
import json
import os
from pathlib import Path
import sqlite3
import subprocess
import sys
import unittest
from unittest.mock import patch

from database import inventory_investigation as investigation
from database.inventory_assessment_cli import retain_assessment
from database.inventory_assessment_table import export_table
from database.inventory_cli import store_export
from database.inventory_export_cli import export_inventory
from engine.__main__ import main as engine_main
from tests import test_assessment_queue_export as fixtures


class Page(HTMLParser):
    def __init__(self, text):
        super().__init__(convert_charrefs=True)
        self.tags, self.attributes, self.text = [], [], []
        self.feed(text)

    def handle_starttag(self, tag, attrs):
        self.tags.append(tag)
        self.attributes.extend(attrs)

    def handle_data(self, text):
        self.text.append(text)


@unittest.skipUnless(os.name == 'posix', 'private evidence requires POSIX')
class InvestigationTests(unittest.TestCase):
    def setUp(self):
        fixtures.AssessmentQueueTests.setUp(self)
        self.output = self.root/'asset.html'
        self.asset_id = 'asset-752c9c1b37e66798'

    def export(self, **changes):
        with patch('socket.socket', side_effect=AssertionError('network forbidden')):
            return investigation.export_investigation(self.database, self.original.read_bytes(), self.output,
                **(dict(expected_database_sha256=self.pin, asset_id=self.asset_id,
                        as_of=date(2026, 11, 15)) | changes))

    def retain(self, records):
        discovery = self.root/'custom-discovery.sqlite'
        store_export(self.original, discovery, scope='synthetic',
            observed_at=datetime(2026, 10, 23, tzinfo=timezone.utc))
        self.database = self.root/'custom-assessment.sqlite'
        retain_assessment(discovery, ('\n'.join(json.dumps(r) for r in records)+'\n').encode(),
            (fixtures.EXAMPLES/'ownership-directory.json').read_bytes(), self.database,
            as_of=date(2026, 10, 23), assessed_at=datetime(2026, 10, 23, 1, tzinfo=timezone.utc),
            export_data=self.original.read_bytes())
        discovery.unlink()
        self.before = self.database.read_bytes()
        self.pin = hashlib.sha256(self.before).hexdigest()

    def test_native_report_joins_source_evidence_and_dated_work_without_mutation(self):
        result = self.export()
        page = Page(self.output.read_text())
        text = ''.join(page.text)
        for expected in ('checkout.example.test', '11111111-2222-4333-8444-555555555555',
                         'synthetic-checkout-review', 'Synthetic public API configuration finding',
                         'cloud-platform', '2026-10-23', '2026-11-15', '"previous_overdue": false',
                         '"current_overdue": true', '"score": 75', 'Escalate the overdue',
                         self.pin, hashlib.sha256(self.original.read_bytes()).hexdigest(),
                         'assessment_reproduced', 'bound_current_model'):
            self.assertIn(expected, text)
        self.assertEqual((result['finding_count'], result['observation_count']), (1, 1))
        self.assertFalse(result['unassessed'])
        self.assertFalse(result['accepted_ownership'])
        self.assertFalse(result['remediation_performed'])
        self.assertEqual(self.output.stat().st_mode & 0o777, 0o600)
        self.assertEqual(self.database.read_bytes(), self.before)
        self.assertEqual(result['output_sha256'], hashlib.sha256(self.output.read_bytes()).hexdigest())

    def test_unassessed_asset_does_not_acquire_other_assets_findings(self):
        assets = export_inventory(self.database, export_data=self.original.read_bytes())['assets']
        unassessed = next(item for item in assets if not item['findings'])
        result = self.export(asset_id=unassessed['asset']['asset_id'])
        self.assertTrue(result['unassessed'])
        self.assertEqual(result['finding_count'], 0)
        text = ''.join(Page(self.output.read_text()).text)
        self.assertIn('No supplied findings', text)
        self.assertNotIn('synthetic-checkout-review', text)
        self.assertNotIn('checkout.example.test', text)

    def test_exact_selection_required_and_pin_checked_before_sql(self):
        with patch.object(investigation, 'build_queues', side_effect=AssertionError('no SQL before pin')):
            for pin in ('invalid', '0'*64):
                with self.assertRaises(ValueError): self.export(expected_database_sha256=pin)
        for asset in ('checkout.example.test', 'missing-asset', '', 'x'*257):
            with self.assertRaises(ValueError): self.export(asset_id=asset)
        self.assertFalse(self.output.exists())

    def test_supplied_markup_urls_controls_and_entities_remain_inert_text(self):
        record = json.loads((fixtures.EXAMPLES/'inventory-findings.jsonl').read_text())
        malicious = '</pre><script>alert(1)</script><img src="https://example.test/">&copy;\n\u202e'
        record['finding']['finding_id'] = malicious
        record['finding']['description'] = malicious
        self.retain([record])
        self.export()
        page = Page(self.output.read_text())
        self.assertFalse(set(page.tags) & {'script', 'img', 'iframe', 'a', 'link', 'form', 'object', 'svg'})
        self.assertFalse(any(k.startswith('on') or k in ('href', 'src') for k, _ in page.attributes))
        self.assertIn('Content-Security-Policy', [v for k, v in page.attributes if k == 'http-equiv'])
        self.assertTrue(any(k == 'content' and "default-src 'none'" in v for k, v in page.attributes))
        self.assertIn('https://example.test/', ''.join(page.text))
        self.assertIn('&copy;', ''.join(page.text))
        self.assertIn('\\u202e', ''.join(page.text))
        self.assertNotIn('\u202e', self.output.read_text())

    def test_multiple_findings_keep_unmatched_and_ambiguous_routing(self):
        record = json.loads((fixtures.EXAMPLES/'inventory-findings.jsonl').read_text())
        second = json.loads(json.dumps(record)); second['finding']['finding_id'] = 'second'
        second['asset_tags'] = {}
        third = json.loads(json.dumps(record)); third['finding']['finding_id'] = 'third'
        third['asset_tags'] = {'owner_group': 'cloud-platform', 'exposure': 'internet'}
        self.retain([record, second, third])
        self.assertEqual(self.export()['finding_count'], 3)
        text = ''.join(Page(self.output.read_text()).text)
        self.assertIn('"status": "unmatched"', text)
        self.assertIn('"status": "ambiguous"', text)
        self.assertIn('"candidate_team_ids"', text)
        sections = self.output.read_text().split('<section>')[1:]
        by_status = {}
        for section in sections:
            visible = section.split('<details', 1)[0]
            for status in ('resolved', 'unmatched', 'ambiguous'):
                if '<dt>Routing status</dt><dd>&quot;' + status + '&quot;</dd>' in visible:
                    by_status[status] = ''.join(Page(visible).text)
        self.assertEqual(set(by_status), {'resolved', 'unmatched', 'ambiguous'})
        self.assertIn('No ownership rule matched the supplied asset tags', by_status['unmatched'])
        self.assertIn('Candidate teams[]', by_status['unmatched'])
        self.assertIn('Equally specific ownership rules point to different teams', by_status['ambiguous'])
        self.assertIn('Candidate teams', by_status['ambiguous'])
        self.assertIn('Matched rules', by_status['ambiguous'])
        self.assertIn('cloud-platform', by_status['ambiguous'])
        self.assertIn('application-security', by_status['ambiguous'])
        self.assertIn('internet-facing-review', by_status['ambiguous'])
        self.assertIn('cloud-platform-owned', by_status['ambiguous'])
        self.assertIn('Proposed team"None proposed"', by_status['ambiguous'])
        self.assertIn('Proposed team"cloud-platform"', by_status['resolved'])

    def test_dated_table_finding_opens_exact_evidence_and_keeps_other_findings(self):
        record = json.loads((fixtures.EXAMPLES/'inventory-findings.jsonl').read_text())
        second = json.loads(json.dumps(record))
        second['finding'].update(finding_id='synthetic-secondary-finding', description='Secondary fixture')
        self.retain([record, second])
        table_path = self.root/'review.csv'
        export_table(self.database, self.original.read_bytes(), table_path,
            expected_database_sha256=self.pin, as_of=date(2026, 11, 15))
        rows = list(csv.DictReader(io.StringIO(table_path.read_text())))
        selected = next(row for row in rows if row['finding_id'] == 'synthetic-secondary-finding')
        other_asset = next(row for row in rows if row['row_kind'] == 'unassessed_asset')
        with self.assertRaisesRegex(ValueError, 'finding not found'):
            self.export(finding_id=selected['finding_id'], asset_id=other_asset['asset_id'])
        with self.assertRaisesRegex(ValueError, 'only one'):
            self.export(finding_id=selected['finding_id'], observation_id='another-focus')
        self.assertFalse(self.output.exists())
        args = ['inventory', 'investigate', str(self.database), '--export', str(self.original),
            '--expected-database-sha256', self.pin, '--asset-id', selected['asset_id'],
            '--finding-id', selected['finding_id'], '--as-of', selected['review_as_of'],
            '--output', str(self.output)]
        with redirect_stdout(io.StringIO()) as output, redirect_stderr(io.StringIO()) as errors:
            self.assertEqual(engine_main(args), 0)
        self.assertEqual(errors.getvalue(), '')
        self.assertNotIn(selected['finding_id'], output.getvalue())
        self.assertEqual(json.loads(output.getvalue())['finding_count'], 2)
        html = self.output.read_text()
        focus, remainder = html.split('<section id="focused-finding">', 1)[1].split('</section>', 1)
        self.assertIn('href="#focused-finding"', html)
        self.assertIn('<details open><summary>Retained finding', focus)
        self.assertIn('Secondary fixture', focus)
        self.assertIn('synthetic-checkout-review', html)
        self.assertNotIn('synthetic-checkout-review', focus)
        self.assertNotIn('<details open>', remainder)
        self.assertIn('Source observations', html)
        self.assertEqual(self.database.read_bytes(), self.before)

    def test_changed_original_and_changed_decisions_reject_even_with_repin(self):
        with self.assertRaises(ValueError):
            investigation.export_investigation(self.database, self.original.read_bytes()+b'\n', self.output,
                expected_database_sha256=self.pin, asset_id=self.asset_id, as_of=date(2026, 11, 15))
        # The whole assessment is verified, including an asset other than the selection.
        assets = export_inventory(self.database, export_data=self.original.read_bytes())['assets']
        unassessed_id = next(item['asset']['asset_id'] for item in assets if not item['findings'])
        with sqlite3.connect(self.database) as db:
            db.execute('DROP TRIGGER remediation_plans_no_update')
            db.execute("UPDATE remediation_plans SET priority='P3'")
        self.pin = hashlib.sha256(self.database.read_bytes()).hexdigest()
        with self.assertRaises(ValueError): self.export(asset_id=unassessed_id)
        self.assertFalse(self.output.exists())

    def test_single_capture_uses_original_bytes_when_public_path_changes(self):
        original = investigation.build_queues
        def mutate(*args, **kwargs):
            self.database.write_bytes(b'changed public path after capture')
            return original(*args, **kwargs)
        with patch.object(investigation, 'build_queues', side_effect=mutate):
            self.assertEqual(self.export()['finding_count'], 1)
        self.assertIn(self.pin, self.output.read_text())

    def test_date_bound_output_budget_closed_store_and_current_model_required(self):
        with self.assertRaises(ValueError): self.export(as_of=date(2026, 10, 22))
        with patch.object(investigation, 'MAX_REPORT_BYTES', 100):
            with self.assertRaises(ValueError): self.export()
        sidecar = Path(str(self.database)+'-wal'); sidecar.write_bytes(b'active')
        with self.assertRaises(ValueError): self.export()
        sidecar.unlink()
        with sqlite3.connect(self.database) as db: db.execute('DROP TABLE inventory_assessment_model')
        self.pin = hashlib.sha256(self.database.read_bytes()).hexdigest()
        with self.assertRaises(ValueError): self.export()
        self.assertFalse(self.output.exists())

    def test_s3_saved_inventory_uses_the_same_local_investigation(self):
        self.original = fixtures.EXAMPLES/'s3-list-buckets.json'
        discovery = self.root/'s3.sqlite'; self.database = self.root/'s3-assessed.sqlite'
        store_export(self.original, discovery, scope='synthetic', source_format='s3', account='123456789012',
            observed_at=datetime(2026, 10, 23, tzinfo=timezone.utc))
        self.asset_id = export_inventory(discovery, export_data=self.original.read_bytes())['assets'][0]['asset']['asset_id']
        record = json.loads((fixtures.EXAMPLES/'inventory-findings.jsonl').read_text())
        record['finding']['asset_id'] = self.asset_id
        retain_assessment(discovery, (json.dumps(record)+'\n').encode(),
            (fixtures.EXAMPLES/'ownership-directory.json').read_bytes(), self.database,
            as_of=date(2026, 10, 23), assessed_at=datetime(2026, 10, 23, 1, tzinfo=timezone.utc),
            export_data=self.original.read_bytes())
        discovery.unlink(); self.pin = hashlib.sha256(self.database.read_bytes()).hexdigest()
        self.assertEqual(self.export()['finding_count'], 1)
        self.assertIn('aws-s3-export', ''.join(Page(self.output.read_text()).text))

    def test_deterministic_cli_is_private_and_existing_output_preserved(self):
        args = ['inventory', 'investigate', str(self.database), '--export', str(self.original),
            '--expected-database-sha256', self.pin, '--asset-id', self.asset_id,
            '--as-of', '2026-11-15', '--output', str(self.output)]
        with redirect_stdout(io.StringIO()) as output, redirect_stderr(io.StringIO()) as errors:
            self.assertEqual(engine_main(args), 0)
        summary = json.loads(output.getvalue())
        self.assertEqual(summary['status'], 'asset_investigation_exported')
        self.assertNotIn(self.asset_id, output.getvalue()+errors.getvalue())
        self.assertNotIn(str(self.root), output.getvalue()+errors.getvalue())
        before = self.output.read_bytes()
        with redirect_stdout(io.StringIO()) as output, redirect_stderr(io.StringIO()) as errors:
            self.assertEqual(engine_main(args), 2)
        self.assertEqual(output.getvalue(), '')
        self.assertEqual(self.output.read_bytes(), before)
        self.output.unlink()
        self.assertEqual(self.export(), summary)
        self.assertEqual(self.output.read_bytes(), before)
        self.output.unlink(); self.output.symlink_to(self.database)
        with self.assertRaises(FileExistsError): self.export()
        self.assertEqual(self.database.read_bytes(), self.before)

    def test_help_runs_without_optional_packages(self):
        result = subprocess.run([sys.executable, '-S', '-m', 'engine', 'inventory', 'investigate', '--help'],
            cwd=fixtures.ROOT, text=True, capture_output=True, timeout=10)
        self.assertEqual((result.returncode, result.stderr), (0, ''))
        self.assertIn('--asset-id', result.stdout)


if __name__ == '__main__':
    unittest.main()
