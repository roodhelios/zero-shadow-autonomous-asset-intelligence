"""Native SQLite hostname lookup preserves ambiguity and the exact-ID handoff."""

from contextlib import redirect_stdout,redirect_stderr
from datetime import date,datetime,timezone
import hashlib
from io import StringIO
import json
import os
from pathlib import Path
import sqlite3
import subprocess
import sys
import unittest
from unittest.mock import patch

from database import inventory_lookup as lookup
from database.inventory_assessment_cli import retain_assessment
from database.inventory_cli import store_export
from database.inventory_investigation import export_investigation
from tests import test_assessment_queue_export as fixtures


@unittest.skipUnless(os.name=='posix','private evidence requires POSIX')
class LookupTests(unittest.TestCase):
    def setUp(self):
        fixtures.AssessmentQueueTests.setUp(self)
        self.output=self.root/'candidates.json'
    def find(self,hostname='checkout.example.test',**changes):
        with patch('socket.socket',side_effect=AssertionError('network forbidden')):
            return lookup.lookup_candidates(self.database,self.original.read_bytes(),
                **(dict(expected_database_sha256=self.pin,hostname=hostname)|changes))
    def test_exact_candidate_reaches_unchanged_investigation_workflow(self):
        result=self.find()
        self.assertEqual(result['match_status'],'one_candidate')
        self.assertEqual(result['candidates'],[dict(asset_id='asset-752c9c1b37e66798',
            observation_count=1,finding_count=1,unassessed=False)])
        self.assertFalse(result['asset_selected']);self.assertFalse(result['source_identity_verified'])
        exported=lookup.export_candidates(self.database,self.original.read_bytes(),self.output,
            expected_database_sha256=self.pin,hostname='checkout.example.test')
        self.assertEqual(json.loads(self.output.read_text()),result)
        self.assertEqual(self.output.stat().st_mode&0o777,0o600)
        self.assertEqual(exported['output_sha256'],hashlib.sha256(self.output.read_bytes()).hexdigest())
        page=self.root/'selected.html'
        investigated=export_investigation(self.database,self.original.read_bytes(),page,
            expected_database_sha256=self.pin,asset_id=result['candidates'][0]['asset_id'],as_of=date(2026,11,15))
        self.assertEqual(investigated['finding_count'],1)
        self.assertEqual(self.database.read_bytes(),self.before)
        self.assertNotIn('observations',result['candidates'][0])

    def test_literal_matching_has_no_case_folding_wildcards_or_fallback(self):
        for value in ('Checkout.example.test','checkout.example.test.','checkout%','*','not-present'):
            with self.subTest(value=value):
                result=self.find(value);self.assertEqual(result['match_status'],'no_candidates')
                self.assertEqual(result['candidates'],[]);self.assertFalse(result['asset_selected'])

    def duplicate_inventory(self,hostname):
        original=self.root/'duplicates.json'
        original.write_text(json.dumps([dict(hostname='checkout.example.test',uuid='11111111-2222-4333-8444-555555555555'),
            dict(hostname=hostname,uuid='11111111-2222-4333-8444-666666666666'),
            dict(hostname=hostname,uuid='aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee')]))
        discovery=self.root/'duplicate-discovery.sqlite';database=self.root/'duplicate-assessment.sqlite'
        store_export(original,discovery,scope='synthetic',observed_at=datetime(2026,10,23,tzinfo=timezone.utc))
        retain_assessment(discovery,(fixtures.EXAMPLES/'inventory-findings.jsonl').read_bytes(),
            (fixtures.EXAMPLES/'ownership-directory.json').read_bytes(),database,
            as_of=date(2026,10,23),assessed_at=datetime(2026,10,23,1,tzinfo=timezone.utc),export_data=original.read_bytes())
        pin=hashlib.sha256(database.read_bytes()).hexdigest()
        return database,original,pin

    def test_duplicate_short_hostname_keeps_two_distinct_ids_and_unassessed_states(self):
        database,original,pin=self.duplicate_inventory('duplicate')
        result=lookup.lookup_candidates(database,original.read_bytes(),expected_database_sha256=pin,
            hostname='duplicate')
        self.assertEqual(result['match_status'],'ambiguous_candidates')
        self.assertEqual(len({x['asset_id'] for x in result['candidates']}),2)
        self.assertTrue(all(x['unassessed'] for x in result['candidates']))
        self.assertFalse(result['asset_selected'])
        with patch.object(lookup,'MAX_CANDIDATES',1),self.assertRaises(ValueError):
            lookup.lookup_candidates(database,original.read_bytes(),expected_database_sha256=pin,hostname='duplicate')

    def test_existing_fqdn_correlation_is_visible_but_not_an_identity_guarantee(self):
        database,original,pin=self.duplicate_inventory('duplicate.example.test')
        result=lookup.lookup_candidates(database,original.read_bytes(),expected_database_sha256=pin,
            hostname='duplicate.example.test')
        self.assertEqual(result['match_status'],'one_candidate')
        self.assertEqual(result['candidates'][0]['observation_count'],2)
        self.assertFalse(result['asset_selected']);self.assertFalse(result['source_identity_verified'])

    def test_each_source_record_keeps_its_observation_under_a_shared_asset(self):
        database, original, pin = self.duplicate_inventory('duplicate.example.test')
        options = dict(expected_database_sha256=pin, source='osquery-system-info')
        ids = ('11111111-2222-4333-8444-666666666666', 'aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee')
        with patch('socket.socket', side_effect=AssertionError('network forbidden')):
            results = [lookup.lookup_candidates(database, original.read_bytes(),
                       source_record_id=record, **options) for record in ids]
            missed = lookup.lookup_candidates(database, original.read_bytes(),
                **(options | dict(source='another-source', source_record_id=ids[0])))
        self.assertEqual(missed['match_status'], 'no_candidates')
        a, b = [r['candidates'][0] for r in results]
        self.assertEqual(a['asset_id'], b['asset_id'])
        self.assertEqual(a['observation_count'], 2)
        self.assertEqual(len(a['matched_observation_ids']), 1)
        self.assertEqual(len(b['matched_observation_ids']), 1)
        self.assertNotEqual(a['matched_observation_ids'], b['matched_observation_ids'])
        self.assertTrue(all(not r['asset_selected'] for r in results))

    def test_source_record_focus_opens_only_its_observation_and_preserves_context(self):
        database, original, pin = self.duplicate_inventory('duplicate.example.test')
        selected = 'aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee'
        sibling = '11111111-2222-4333-8444-666666666666'
        other = '11111111-2222-4333-8444-555555555555'
        def candidate(record_id):
            return lookup.lookup_candidates(database, original.read_bytes(),
                expected_database_sha256=pin, source='osquery-system-info',
                source_record_id=record_id)['candidates'][0]
        match = candidate(selected)
        focus = match['matched_observation_ids'][0]
        page = self.root/'focused.html'
        args = [sys.executable, '-S', '-m', 'engine', 'inventory', 'investigate', str(database),
            '--export', str(original), '--expected-database-sha256', pin,
            '--asset-id', match['asset_id'], '--as-of', '2026-11-15',
            '--output', str(page), '--observation-id']
        for wrong in (candidate(other)['matched_observation_ids'][0], selected):
            result = subprocess.run(args + [wrong], cwd=fixtures.ROOT, capture_output=True, text=True, timeout=30)
            self.assertEqual((result.returncode, result.stdout), (2, ''))
            self.assertNotIn(wrong, result.stderr)
            self.assertFalse(page.exists())
        result = subprocess.run(args + [focus], cwd=fixtures.ROOT, capture_output=True, text=True, timeout=30)
        self.assertEqual((result.returncode, result.stderr), (0, ''))
        self.assertEqual(json.loads(result.stdout)['observation_count'], 2)
        self.assertNotIn(focus, result.stdout)
        html = page.read_text()
        self.assertIn('href="#focused-observation"', html)
        self.assertEqual(html.count(' open>'), 1)
        focused = html.split('<details id="focused-observation" open>', 1)[1].split('</details>', 1)[0]
        self.assertIn(selected, focused)
        self.assertNotIn(sibling, focused)
        self.assertIn(sibling, html)
        self.assertNotIn(other, html)
        self.assertIn('No supplied findings', html)
        self.assertEqual(hashlib.sha256(database.read_bytes()).hexdigest(), pin)

    def test_source_and_record_required_and_exclusive_with_hostname(self):
        cases = [dict(source='osquery-system-info'), dict(source_record_id='record'),
                 dict(source='source', source_record_id='record', hostname='label'),
                 dict(source='source', source_record_id='record\n')]
        with patch.object(lookup, '_snapshot', side_effect=AssertionError('must not read')):
            for selection in cases:
                with self.subTest(selection=selection), self.assertRaises(ValueError):
                    lookup.lookup_candidates(self.database, self.original.read_bytes(),
                        expected_database_sha256=self.pin, **selection)

    def test_source_record_cli_minimizes_stdout_and_rejects_changed_original(self):
        record = '11111111-2222-4333-8444-555555555555'
        command = [sys.executable, '-S', '-m', 'engine', 'inventory', 'lookup', str(self.database),
            '--export', str(self.original), '--expected-database-sha256', self.pin,
            '--source', 'osquery-system-info', '--source-record-id', record, '--output', str(self.output)]
        child = subprocess.run(command, cwd=fixtures.ROOT, capture_output=True, text=True, timeout=30)
        self.assertEqual(child.returncode, 0, child.stderr)
        self.assertNotIn(record, child.stdout)
        self.assertNotIn(str(self.root), child.stdout)
        result = json.loads(self.output.read_text())
        self.assertEqual(result['report_type'], 'verified-source-record-candidates')
        self.assertEqual(result['candidates'][0]['asset_id'], 'asset-752c9c1b37e66798')
        self.assertEqual(self.database.read_bytes(), self.before)
        with self.assertRaises(ValueError):
            lookup.lookup_candidates(self.database, self.original.read_bytes() + b' ',
                expected_database_sha256=self.pin, source='osquery-system-info', source_record_id=record)

    def test_pin_and_query_validation_precede_replay(self):
        with patch.object(lookup,'verify_assessment',side_effect=AssertionError('must not read SQL')):
            for pin in ('invalid','0'*64):
                with self.assertRaises(ValueError):self.find(expected_database_sha256=pin)
            for name in ('',' x','x\n','x'*254,None,True):
                with self.assertRaises(ValueError):self.find(name)

    def test_entire_assessment_is_checked_before_a_missing_or_matching_query(self):
        with self.assertRaises(ValueError):lookup.lookup_candidates(self.database,self.original.read_bytes()+b' ',
            expected_database_sha256=self.pin,hostname='not-present')
        with sqlite3.connect(self.database) as connection:
            connection.execute('DROP TRIGGER remediation_plans_no_update')
            connection.execute("UPDATE remediation_plans SET priority='P3'")
        pin=hashlib.sha256(self.database.read_bytes()).hexdigest()
        for value in ('not-present','checkout.example.test','worker.example.test'):
            with self.assertRaises(ValueError):self.find(value,expected_database_sha256=pin)

    def test_existing_outputs_bounds_and_active_sidecars_preserve_files(self):
        self.output.write_bytes(b'prior')
        args=dict(expected_database_sha256=self.pin,hostname='checkout.example.test')
        with self.assertRaises(FileExistsError):lookup.export_candidates(self.database,self.original.read_bytes(),self.output,**args)
        self.assertEqual(self.output.read_bytes(),b'prior');self.output.unlink()
        self.output.symlink_to(self.database)
        with self.assertRaises(FileExistsError):lookup.export_candidates(self.database,self.original.read_bytes(),self.output,**args)
        self.assertEqual(self.database.read_bytes(),self.before);self.output.unlink()
        with patch.object(lookup,'MAX_REPORT_BYTES',1),self.assertRaises(ValueError):
            lookup.export_candidates(self.database,self.original.read_bytes(),self.output,**args)
        self.assertFalse(self.output.exists())
        side=Path(str(self.database)+'-wal');side.write_bytes(b'')
        with self.assertRaises(ValueError):self.find()

    def test_actual_root_subprocess_and_sanitized_failure(self):
        command=[sys.executable,'-S','-m','engine','inventory','lookup',str(self.database),
            '--export',str(self.original),'--expected-database-sha256',self.pin,
            '--hostname','checkout.example.test','--output',str(self.output)]
        child=subprocess.run(command,cwd=fixtures.ROOT,capture_output=True,text=True,timeout=30)
        self.assertEqual(child.returncode,0);result=json.loads(child.stdout)
        self.assertEqual(result['candidate_count'],1)
        for omitted in ('checkout.example.test','asset-752c9c1b37e66798',str(self.root)):
            self.assertNotIn(omitted,child.stdout)
        with redirect_stdout(StringIO()) as out,redirect_stderr(StringIO()) as err:
            self.assertEqual(lookup.main([str(self.database),'--export',str(self.original),
                '--expected-database-sha256','0'*64,'--hostname','private.example.test','--output',str(self.output)]),2)
        self.assertEqual(out.getvalue(),'');self.assertNotIn('private.example.test',err.getvalue())


if __name__=='__main__':unittest.main()
