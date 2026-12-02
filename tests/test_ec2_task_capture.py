"""Task, purpose and time bindings remain independent of signature validity."""

import base64
import copy
from contextlib import redirect_stderr, redirect_stdout
from io import StringIO
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from tests import test_ec2_collector_attestation as fixtures
from engine.discovery import ec2_task_capture as task_capture

encoded=fixtures.encoded
digest=fixtures.digest


class TaskCaptureTests(unittest.TestCase):
    def setUp(self):
        fixtures.CollectorAttestationTests.setUp(self)
        self.policy['authority']['purpose']=task_capture.PURPOSE
        self.policy_data=encoded(self.policy)
        self.request=dict(schema_version=1,task_id='fixture-task-one',scope='synthetic',account='111122223333',
            region='us-east-1',audience='fixture-review',issued_at='2026-11-22T12:00:00Z',
            expires_at='2026-11-22T12:10:00Z',expectations_sha256=digest(self.roster))
        self.request_data=encoded(self.request)
        self.settings=dict(self.options,expected_policy_sha256=digest(self.policy_data),
            expected_request_sha256=digest(self.request_data))
        self.claim=task_capture.create_claim(self.export,self.roster,self.request_data,self.policy_data,
            **self.settings,key_id='fixture-collector',seed=self.signer.encode(),
            captured_at='2026-11-22T12:00:30Z',expires_at='2026-11-22T12:09:00Z')

    def verify(self,request=None,claim=None,policy=None,**changes):
        request=self.request_data if request is None else encoded(request)
        claim=encoded(self.claim if claim is None else claim)
        policy=self.policy_data if policy is None else encoded(policy)
        settings=dict(self.settings,expected_request_sha256=digest(request),expected_policy_sha256=digest(policy),**changes)
        return task_capture.verify_claim(self.export,self.roster,request,claim,policy,
            expected_claim_sha256=digest(claim),**settings)

    def sign(self,claim):
        claim=copy.deepcopy(claim)
        claim['signature_b64']=base64.b64encode(self.signer.sign(task_capture._message(claim)).signature).decode()
        return claim

    def test_real_signature_binds_task_but_does_not_establish_capture_truth(self):
        report=self.verify()
        self.assertTrue(report['collector_signature_verified']);self.assertTrue(report['selected_task_bound'])
        self.assertTrue(report['capture_time_is_claim']);self.assertFalse(report['one_time_use_enforced'])
        self.assertFalse(report['aws_source_verified']);self.assertFalse(report['collection_completeness_established'])
        self.assertFalse(report['network_review']['selected_roster_matches'])
        self.assertEqual(report,self.verify())

    def test_different_task_rejects_even_when_all_outer_pins_are_updated(self):
        changed=self.request|{'task_id':'fixture-task-two'}
        with self.assertRaises(ValueError):self.verify(request=changed)
        claim=self.sign(self.claim|{'request_sha256':digest(encoded(changed))})
        self.assertTrue(self.verify(request=changed,claim=claim)['selected_task_bound'])
        with self.assertRaises(ValueError):self.verify(claim=self.claim|{'request_sha256':digest(encoded(changed))})

    def test_valid_signatures_cannot_backdate_or_extend_beyond_task(self):
        for field,value in (('captured_at','2026-11-22T11:59:59Z'),('expires_at','2026-11-22T12:10:01Z')):
            with self.subTest(field=field),self.assertRaises(ValueError):
                self.verify(claim=self.sign(self.claim|{field:value}))
        for instant in ('2026-11-22T11:59:59Z','2026-11-22T12:10:00Z'):
            with self.subTest(at=instant),self.assertRaises(ValueError):self.verify(at=instant)
        self.assertTrue(self.verify(at=self.claim['captured_at'])['selected_task_bound'])

    def test_tampered_in_window_claim_and_signature_are_rejected(self):
        for change in ({'captured_at':'2026-11-22T12:00:31Z'},
                       {'expires_at':'2026-11-22T12:08:00Z'},
                       {'signature_b64':base64.b64encode(bytes(64)).decode()}):
            with self.subTest(fields=list(change)),self.assertRaises(ValueError):
                self.verify(claim=self.claim|change)

    def test_task_exact_fields_bounds_context_and_roster_are_required(self):
        for change in ({'schema_version':True},{'task_id':'bad ID'},{'extra':True},{'scope':'owned'},
            {'expires_at':'2026-11-22T12:15:01Z'},{'expectations_sha256':'0'*64},{'expectations_sha256':[]}):
            task=self.request|change
            claim=self.sign(self.claim|{'request_sha256':digest(encoded(task))})
            with self.subTest(fields=list(change)),self.assertRaises(ValueError):self.verify(request=task,claim=claim)

    def test_all_three_outer_pins_precede_parsing(self):
        claim=encoded(self.claim)
        for name in ('request','claim','policy'):
            settings=dict(self.settings,expected_claim_sha256=digest(claim))
            settings['expected_'+name+'_sha256']='0'*64
            with self.subTest(name=name),patch.object(task_capture,'_json',side_effect=AssertionError('no parse')),self.assertRaises(ValueError):
                task_capture.verify_claim(self.export,self.roster,self.request_data,claim,self.policy_data,**settings)

    def test_other_purpose_revoked_key_and_changed_original_are_not_authorized(self):
        for purpose in (fixtures.attestation.PURPOSE,'zero-shadow-history-approval-v1'):
            policy=copy.deepcopy(self.policy);policy['authority']['purpose']=purpose
            with self.subTest(purpose=purpose),self.assertRaises(ValueError):self.verify(policy=policy)
        policy=copy.deepcopy(self.policy);policy['authority']['keys'][0]['state']='revoked'
        with self.assertRaises(ValueError):self.verify(policy=policy)
        with patch.object(task_capture.capture,'_review',side_effect=AssertionError('no projection')),self.assertRaises(ValueError):
            task_capture.verify_claim(self.export+b' ',self.roster,self.request_data,encoded(self.claim),self.policy_data,
                expected_claim_sha256=digest(encoded(self.claim)),**self.settings)

    def test_cli_private_read_only_output_and_fixed_failure(self):
        with tempfile.TemporaryDirectory() as directory:
            root=Path(directory);paths=[]
            for name,data in (('export',self.export),('roster',self.roster),('request',self.request_data),
                              ('claim',encoded(self.claim)),('policy',self.policy_data)):
                path=root/name;path.write_bytes(data);paths.append(path)
            output=root/'review.json';args=['verify',*(str(path) for path in paths),'--output',str(output)]
            for name,value in dict(self.settings,expected_claim_sha256=digest(encoded(self.claim))).items():
                args+=['--'+name.replace('_','-'),str(value)]
            stdout,stderr=StringIO(),StringIO()
            with redirect_stdout(stdout),redirect_stderr(stderr):self.assertEqual(task_capture.main(args),0)
            self.assertNotIn(str(root),stdout.getvalue());self.assertNotIn('fixture-task-one',stdout.getvalue())
            self.assertEqual(output.stat().st_mode&0o777,0o600)
            original=output.read_bytes();stdout,stderr=StringIO(),StringIO()
            with redirect_stdout(stdout),redirect_stderr(stderr):self.assertEqual(task_capture.main(args),2)
            self.assertEqual(stdout.getvalue(),'');self.assertNotIn(str(root),stderr.getvalue())
            self.assertEqual(output.read_bytes(),original)

    def test_complete_offline_demo(self):
        self.assertTrue(task_capture.exercise()['different_task_rejected'])
