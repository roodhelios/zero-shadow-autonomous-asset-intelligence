"""One retained directory keeps originals, native decisions and dated queues together."""

from contextlib import redirect_stdout,redirect_stderr
from io import StringIO
import json
import unittest
from unittest.mock import patch

import test_s3_case_assessment as fixtures
from engine import s3_case_directory as workflow
from engine.discovery import s3_policy_review as policy


class CaseDirectoryTests(unittest.TestCase):
    def setUp(self):
        self.f=fixtures.CaseAssessmentTests();self.f.setUp();self.addCleanup(self.f.doCleanups)
        self.owners=self.f.root/'owners.json';self.owners.write_bytes(self.f.owners)
        self.output=self.f.root/'complete-case'
        self.settings=self.f.settings|self.f.dates|dict(queue_as_of='2026-11-30')

    def retain(self,**changes):
        return workflow.retain_directory(self.f.inputs/'selection.json',self.owners,self.output,
            **(self.settings|changes))

    def verify(self,pin,**changes):
        return workflow.verify_directory(self.output,expected_receipt_sha256=pin,
            **(dict(scope='synthetic',queue_as_of='2026-11-30')|changes))

    def test_complete_native_replay_without_separate_inputs_or_owners(self):
        created=self.retain()
        for p in self.f.inputs.iterdir():p.unlink()
        self.f.inputs.rmdir();self.owners.unlink()
        before={p.name:p.read_bytes() for p in self.output.iterdir()};result=self.verify(created['receipt_sha256'])
        self.assertEqual(result['retained_files'],13);self.assertEqual(result['assigned_item_count'],1)
        self.assertTrue(result['all_selected_originals_checked']);self.assertTrue(result['assessment_input_verified'])
        self.assertFalse(result['remediation_performed'])
        self.assertEqual(self.output.stat().st_mode & 0o777,0o700)
        self.assertTrue(all(p.stat().st_mode & 0o777==0o600 for p in self.output.iterdir()))
        self.assertEqual(before,{p.name:p.read_bytes() for p in self.output.iterdir()})

    def test_independent_pins_scope_and_dates_reject_without_output(self):
        for changes in ({'expected_selection_sha256':'0'*64},{'expected_directory_sha256':'0'*64},
                        {'queue_as_of':'2026-11-23'},{'queue_as_of':'20261130'}):
            with self.subTest(changes=changes),self.assertRaises(ValueError):self.retain(**changes)
            self.assertFalse(self.output.exists())
        result=self.retain()
        for pin,changes in [('0'*64,{}),(result['receipt_sha256'],{'scope':'owned'}),
                            (result['receipt_sha256'],{'queue_as_of':'2026-12-01'})]:
            with self.assertRaises(ValueError):self.verify(pin,**changes)

    def test_changed_artifacts_and_sidecars_reject(self):
        created=self.retain()
        for name in ('s3-policy-document.json','assessment.sqlite','case.json','queues.json'):
            p=self.output/name;before=p.read_bytes();p.write_bytes(before+b' ')
            with self.subTest(name=name),self.assertRaises(ValueError):self.verify(created['receipt_sha256'])
            p.write_bytes(before)
        sidecar=self.output/'assessment.sqlite-wal';sidecar.write_bytes(b'')
        with self.assertRaises(ValueError):self.verify(created['receipt_sha256'])

    def test_repinned_edited_queue_still_needs_native_reproduction(self):
        self.retain();p=self.output/'queues.json';document=policy._json(p.read_bytes())
        document['assessment_queues']['queue_document']['queues']['assigned_item_count']=99
        p.write_bytes(policy._canonical(document))
        receipt=self.output/'receipt.json';value=policy._json(receipt.read_bytes())
        value['file_sha256']['queues.json']=policy._digest(p.read_bytes());receipt.write_bytes(policy._canonical(value))
        with self.assertRaises(ValueError):self.verify(policy._digest(receipt.read_bytes()))

    def test_existing_destination_and_failed_publication_preserve_inputs(self):
        self.output.mkdir();(self.output/'keep').write_bytes(b'keep')
        with self.assertRaises(FileExistsError):self.retain()
        self.assertEqual((self.output/'keep').read_bytes(),b'keep')
        (self.output/'keep').unlink();self.output.rmdir()
        from os import link
        count=0
        def fail_on_publication(source,target):
            nonlocal count
            if self.output in target.parents:
                count+=1
                if count==2:raise OSError('synthetic publication failure')
            return link(source,target)
        with patch.object(workflow.os,'link',side_effect=fail_on_publication):
            with self.assertRaises(OSError):self.retain()
        self.assertFalse(self.output.exists());self.assertEqual(self.owners.read_bytes(),self.f.owners)
        self.assertFalse(list(self.f.root.glob('.s3-case-directory-*')))

    def test_symlink_artifact_and_extra_receipt_field_reject(self):
        created=self.retain();p=self.output/'s3-policy-document.json';p.unlink()
        p.symlink_to(self.f.inputs/'s3-policy-document.json')
        with self.assertRaises(OSError):self.verify(created['receipt_sha256'])
        p.unlink();p.write_bytes(self.f.originals['document'])
        receipt=self.output/'receipt.json';value=policy._json(receipt.read_bytes());value['accepted']=True
        receipt.write_bytes(policy._canonical(value))
        with self.assertRaises(ValueError):self.verify(policy._digest(receipt.read_bytes()))

    def test_public_retention_recipient_and_temporary_demo(self):
        common=[]
        for key,value in self.settings.items():common+=['--'+key.replace('_','-'),str(value)]
        output=StringIO()
        with redirect_stdout(output):
            self.assertEqual(workflow.main(['retain',str(self.f.inputs/'selection.json'),
                '--directory-path',str(self.owners),'--output',str(self.output),*common]),0)
        created=json.loads(output.getvalue());args=['verify',str(self.output),'--scope','synthetic',
            '--queue-as-of','2026-11-30','--expected-receipt-sha256',created['receipt_sha256']]
        with redirect_stdout(StringIO()):self.assertEqual(workflow.main(args),0)
        error=StringIO();args[-1]='0'*64
        with redirect_stderr(error):self.assertEqual(workflow.main(args),2)
        self.assertNotIn(str(self.f.root),error.getvalue())
        self.assertTrue(workflow.exercise()['separate_original_paths_removed'])


if __name__=='__main__':unittest.main()
