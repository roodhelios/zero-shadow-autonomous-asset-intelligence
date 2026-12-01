"""Retained-file commands reach the real combined-case SQLite assessment workflow."""

from contextlib import redirect_stdout, redirect_stderr
from io import StringIO
import json
from pathlib import Path
import sqlite3
import tempfile
import unittest
from unittest.mock import patch

from engine.discovery import s3_capture_case as case
from engine.discovery import s3_policy_review as policy

ROOT=Path(__file__).resolve().parents[1]


class CaseAssessmentTests(unittest.TestCase):
    def setUp(self):
        temporary=tempfile.TemporaryDirectory();self.addCleanup(temporary.cleanup)
        self.root=Path(temporary.name);self.inputs=self.root/'inputs'
        fixture=case.prepare_fixture(self.inputs)
        self.selection,self.originals=case.load_inputs(self.inputs/'selection.json',
            expected_selection_sha256=fixture['selection_sha256'],scope='synthetic')
        self.owners=(ROOT/'examples/ownership-directory.json').read_bytes()
        self.settings=dict(scope='synthetic',expected_selection_sha256=fixture['selection_sha256'])
        self.assessment=self.root/'assessment.sqlite'
        self.dates=dict(as_of='2026-11-24',assessed_at='2026-11-24T01:00:00Z',
                        expected_directory_sha256=policy._digest(self.owners))
        guard=patch('socket.socket',side_effect=AssertionError('network forbidden'))
        guard.start();self.addCleanup(guard.stop)

    def create(self,**changes):
        return case.assess_case(self.selection,self.originals,self.owners,self.assessment,
                               **(self.settings|self.dates|changes))

    def verify(self,pin):
        data=policy._canonical(case.review_case(self.selection,self.originals,**self.settings))
        return case.verify_case(data,self.selection,self.originals,expected_report_sha256=policy._digest(data),
            assessment=self.assessment,expected_assessment_sha256=pin,**self.settings)

    def test_actual_native_retention_and_complete_case_assessment_replay(self):
        created=self.create()
        self.assertEqual((created['asset_count'],created['finding_count']),(2,1))
        self.assertEqual(self.assessment.stat().st_mode & 0o777,0o600)
        result=self.verify(created['assessment_sha256'])
        self.assertTrue(result['assessment_input_verified'])
        self.assertFalse(result['effective_exposure_verified'])
        self.assertEqual(list(self.root.glob('.s3-case-assessment-*')),[])

    def test_owner_pin_time_and_selection_errors_do_not_publish(self):
        for changes in ({'expected_directory_sha256':'0'*64},{'expected_selection_sha256':'0'*64},
                        {'assessed_at':'2026-11-24T00:00:01Z'},{'as_of':'20261124'}):
            with self.subTest(changes=changes),self.assertRaises(ValueError):self.create(**changes)
        self.assertFalse(self.assessment.exists())

    def test_no_policy_finding_does_not_manufacture_an_assessment(self):
        originals=dict(self.originals)
        originals['policy']=policy._canonical({'PolicyStatus':{'IsPublic':False}})
        context=policy._json(originals['context']);context['finding']=None
        originals['context']=policy._canonical(context)
        selection=policy._json(self.selection)
        selection['input_sha256']={name:policy._digest(data) for name,data in originals.items()}
        data=policy._canonical(selection)
        with self.assertRaises(ValueError):
            case.assess_case(data,originals,self.owners,self.assessment,
                **(self.settings|self.dates|{'expected_selection_sha256':policy._digest(data)}))
        self.assertFalse(self.assessment.exists())

    def test_existing_output_is_preserved_and_temporary_databases_removed(self):
        self.assessment.write_bytes(b'keep')
        with self.assertRaises(FileExistsError):self.create()
        self.assertEqual(self.assessment.read_bytes(),b'keep')
        self.assertEqual(list(self.root.glob('s3-case-assessment-*')),[])

    def test_database_pin_sidecars_and_changed_native_inputs_reject(self):
        result=self.create()
        with self.assertRaises(ValueError):self.verify('0'*64)
        sidecar=Path(str(self.assessment)+'-wal');sidecar.write_bytes(b'')
        with self.assertRaises(ValueError):self.verify(result['assessment_sha256'])
        sidecar.unlink()
        with sqlite3.connect(self.assessment) as connection:
            connection.execute('DROP TRIGGER assessment_input_no_update')
            connection.execute("UPDATE inventory_assessment_input SET findings_jsonl='{}'")
        with self.assertRaises((ValueError,KeyError)):
            self.verify(policy._digest(self.assessment.read_bytes()))

    def test_pin_is_required_with_database_and_no_sql_open_before_pin(self):
        created=self.create()
        data=policy._canonical(case.review_case(self.selection,self.originals,**self.settings))
        with self.assertRaises(ValueError):
            case.verify_case(data,self.selection,self.originals,expected_report_sha256=policy._digest(data),
                             assessment=self.assessment,**self.settings)
        with patch('database.inventory_assessment_verify.verify_assessment',side_effect=AssertionError('no SQL before pin')):
            with self.assertRaises(ValueError):self.verify('0'*64)

    def test_all_eight_originals_still_required_with_valid_database(self):
        created=self.create();changed=dict(self.originals);changed['document']+=b' '
        data=policy._canonical(case.review_case(self.selection,self.originals,**self.settings))
        with self.assertRaises(ValueError):
            case.verify_case(data,self.selection,changed,expected_report_sha256=policy._digest(data),
                assessment=self.assessment,expected_assessment_sha256=created['assessment_sha256'],**self.settings)

    def test_public_cli_creates_and_verifies_private_assessment(self):
        owners=self.root/'owners.json';owners.write_bytes(self.owners)
        common=[str(self.inputs/'selection.json'),'--scope','synthetic',
                '--expected-selection-sha256',self.settings['expected_selection_sha256']]
        output=StringIO()
        with redirect_stdout(output):
            self.assertEqual(case.main(['assess',*common,'--directory',str(owners),
                '--expected-directory-sha256',policy._digest(self.owners),'--as-of','2026-11-24',
                '--assessed-at','2026-11-24T01:00:00Z','--output',str(self.assessment)]),0)
        created=json.loads(output.getvalue());report=self.root/'case.json'
        report.write_bytes(policy._canonical(case.review_case(self.selection,self.originals,**self.settings)))
        with redirect_stdout(StringIO()):
            self.assertEqual(case.main(['verify',*common,str(report),'--expected-report-sha256',
                policy._digest(report.read_bytes()),'--assessment',str(self.assessment),
                '--expected-assessment-sha256',created['assessment_sha256']]),0)
        error=StringIO()
        with redirect_stderr(error):
            self.assertEqual(case.main(['verify',*common,str(report),'--expected-report-sha256',
                policy._digest(report.read_bytes()),'--assessment',str(self.assessment)]),2)
        self.assertNotIn(str(self.root),error.getvalue())


if __name__=='__main__':unittest.main()
