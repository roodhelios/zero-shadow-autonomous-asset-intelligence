"""Dated queues reproduce the complete selected case and retained assessment."""

from contextlib import redirect_stdout
from io import StringIO
import json
from pathlib import Path
import unittest
from unittest.mock import patch

import test_s3_case_assessment as fixtures
from engine.discovery import s3_capture_case as case
from engine.discovery import s3_policy_review as policy


class CaseQueueTests(unittest.TestCase):
    def setUp(self):
        self.fixture=fixtures.CaseAssessmentTests();self.fixture.setUp()
        self.addCleanup(self.fixture.doCleanups)
        self.f=self.fixture;created=self.f.create()
        self.options=self.f.settings|dict(expected_assessment_sha256=created['assessment_sha256'],as_of='2026-11-30')

    def build(self,**changes):
        return case.build_case_queues(self.f.selection,self.f.originals,self.f.assessment,**(self.options|changes))

    def verify(self,document,**changes):
        data=policy._canonical(document)
        return case.verify_case_queues(data,self.f.selection,self.f.originals,self.f.assessment,
            expected_report_sha256=policy._digest(data),**(self.options|changes))

    def test_native_queues_and_complete_replay_without_source_owner_directory(self):
        before=self.f.assessment.read_bytes();document=self.build()
        result=self.verify(document)
        self.assertEqual((result['assigned_item_count'],result['changed_item_count']),(1,0))
        self.assertTrue(result['all_selected_originals_checked'])
        self.assertFalse(document['case_report']['effective_exposure_verified'])
        self.assertFalse(document['remediation_performed'])
        self.assertEqual(self.f.assessment.read_bytes(),before)

    def test_every_original_is_required_before_queue_planning(self):
        for name in self.f.originals:
            with self.subTest(name=name):
                changed=dict(self.f.originals);changed[name]+=b' '
                with patch('database.inventory_assessment_queue.build_queues',side_effect=AssertionError('must not plan')):
                    with self.assertRaises(ValueError):
                        case.build_case_queues(self.f.selection,changed,self.f.assessment,**self.options)

    def test_independent_pins_and_explicit_canonical_date(self):
        for changes in ({'expected_selection_sha256':'0'*64},{'expected_assessment_sha256':'0'*64},
                        {'as_of':'20261130'},{'as_of':'2026-11-23'}):
            with self.subTest(changes=changes),self.assertRaises(ValueError):self.build(**changes)
        data=policy._canonical(self.build())
        with self.assertRaises(ValueError):
            case.verify_case_queues(data,self.f.selection,self.f.originals,self.f.assessment,
                expected_report_sha256='0'*64,**self.options)

    def test_repinned_report_changes_do_not_reproduce(self):
        original=self.build()
        for change in ('queue','view','extra','type'):
            document=json.loads(policy._canonical(original))
            if change=='queue':document['assessment_queues']['queue_document']['queues']['assigned_item_count']=9
            elif change=='view':document['case_report']['view_pair']='invented'
            elif change=='extra':document['accepted']=True
            else:document['schema_version']=True
            with self.subTest(change=change),self.assertRaises(ValueError):self.verify(document)

    def test_original_database_replacement_cannot_change_captured_planning_input(self):
        from database.inventory_assessment_queue import build_queues
        def replace(snapshot,*args,**kwargs):
            self.f.assessment.write_bytes(b'replaced after capture')
            self.assertNotEqual(Path(snapshot),self.f.assessment)
            return build_queues(snapshot,*args,**kwargs)
        with patch('database.inventory_assessment_queue.build_queues',side_effect=replace):
            document=self.build()
        self.assertEqual(document['assessment_queues']['queue_document']['queues']['assigned_item_count'],1)

    def test_sqlite_sidecars_reject(self):
        for suffix in ('-wal','-shm','-journal'):
            sidecar=Path(str(self.f.assessment)+suffix);sidecar.write_bytes(b'')
            with self.subTest(suffix=suffix),self.assertRaises(ValueError):self.build()
            sidecar.unlink()

    def test_public_commands_publish_private_report_and_preserve_existing_output(self):
        common=[str(self.f.inputs/'selection.json'),'--scope','synthetic',
            '--expected-selection-sha256',self.options['expected_selection_sha256'],
            '--assessment',str(self.f.assessment),'--expected-assessment-sha256',
            self.options['expected_assessment_sha256'],'--as-of','2026-11-30']
        report=self.f.root/'queues.json';output=StringIO()
        with redirect_stdout(output):self.assertEqual(case.main(['queues',*common,'--output',str(report)]),0)
        pin=json.loads(output.getvalue())['report_sha256'];before=report.read_bytes()
        self.assertEqual(report.stat().st_mode & 0o777,0o600)
        with redirect_stdout(StringIO()):
            self.assertEqual(case.main(['verify-queues',*common,str(report),'--expected-report-sha256',pin]),0)
        with self.assertRaises(FileExistsError):policy._publish(report,'replacement')
        self.assertEqual(report.read_bytes(),before)


if __name__=='__main__':unittest.main()
