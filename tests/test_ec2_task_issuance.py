"""Native issuer signatures do not turn collector claims into source truth."""

import base64
import copy
from contextlib import redirect_stderr, redirect_stdout
from io import StringIO
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from tests import test_ec2_task_capture as fixture
from engine.discovery import ec2_task_issuance as issuance

encoded, digest = fixture.encoded, fixture.digest


class TaskIssuanceTests(unittest.TestCase):
    def setUp(self):
        fixture.TaskCaptureTests.setUp(self)
        SigningKey, _ = issuance._crypto()
        self.issuer = SigningKey.generate()
        self.issuer_policy = copy.deepcopy(self.policy)
        self.issuer_policy['authority']['purpose'] = issuance.PURPOSE
        self.issuer_policy['authority']['keys'][0].update(key_id='fixture-issuer',
            public_key_b64=base64.b64encode(self.issuer.verify_key.encode()).decode())
        self.issuer_data = encoded(self.issuer_policy)
        self.selected = self.settings | dict(expected_policy_sha256=digest(self.issuer_data),
                                            expected_task_id=self.request['task_id'])
        self.envelope = issuance.issue_task(self.request_data, self.issuer_data,
            key_id='fixture-issuer', seed=self.issuer.encode(), **self.selected)

    def verify(self, envelope=None, policy=None, **changes):
        envelope = encoded(self.envelope if envelope is None else envelope)
        policy = self.issuer_data if policy is None else encoded(policy)
        selected = self.selected | dict(expected_policy_sha256=digest(policy)) | changes
        return issuance.verify_task(self.request_data, envelope, policy,
                                    expected_issuance_sha256=digest(envelope), **selected)

    def capture(self, **changes):
        values = dict(export=self.export, roster=self.roster, request=self.request_data,
            issuance=encoded(self.envelope), issuer_policy=self.issuer_data, claim=encoded(self.claim),
            collector_policy=self.policy_data, expected_request_sha256=digest(self.request_data),
            expected_issuance_sha256=digest(encoded(self.envelope)), expected_issuer_policy_sha256=digest(self.issuer_data),
            expected_claim_sha256=digest(encoded(self.claim)), expected_collector_policy_sha256=digest(self.policy_data),
            expected_task_id=self.request['task_id'], scope='synthetic', account='111122223333',
            region='us-east-1', audience='fixture-review', at=self.settings['at']) | changes
        return issuance.verify_issued_capture(**values)

    def test_native_issuer_then_collector_review_and_repeatable_read_only_verification(self):
        result = self.capture()
        self.assertEqual(result, self.capture())
        self.assertTrue(result['task_issuance']['task_signature_verified'])
        self.assertTrue(result['capture_review']['collector_signature_verified'])
        self.assertFalse(result['capture_review']['network_review']['selected_roster_matches'])
        self.assertFalse(result['one_time_use_enforced'])
        self.assertFalse(result['aws_source_verified'])

    def test_collector_cannot_issue_a_task_with_issuer_key_identifier(self):
        envelope = self.envelope | {'signature_b64':''}
        envelope['signature_b64'] = base64.b64encode(self.signer.sign(issuance._message(envelope)).signature).decode()
        with self.assertRaises(ValueError):
            self.verify(envelope=envelope)
        with self.assertRaises(ValueError):
            issuance.issue_task(self.request_data, self.issuer_data, key_id='fixture-issuer',
                                seed=self.signer.encode(), **self.selected)

    def test_changed_task_and_explicit_operator_selection_both_reject(self):
        changed = encoded(self.request | {'task_id':'fixture-task-two'})
        with self.assertRaises(ValueError):
            self.capture(request=changed, expected_request_sha256=digest(changed), expected_task_id='fixture-task-two')
        with self.assertRaises(ValueError):
            self.verify(expected_task_id='fixture-task-two')

    def test_all_five_outer_pins_precede_native_parsing_or_collector_use(self):
        for name in ('request', 'issuance', 'issuer_policy', 'claim', 'collector_policy'):
            with self.subTest(name=name), patch.object(issuance, '_json', side_effect=AssertionError('no parse')), \
                    patch.object(issuance.task_capture, 'verify_claim', side_effect=AssertionError('no collector')), \
                    self.assertRaises(ValueError):
                self.capture(**{'expected_'+name+'_sha256':'0'*64})

    def test_bad_issuer_stops_before_collector_or_original_projection(self):
        envelope = encoded(self.envelope | {'signature_b64':base64.b64encode(bytes(64)).decode()})
        with patch.object(issuance.task_capture, 'verify_claim', side_effect=AssertionError('no collector')), \
                self.assertRaises(ValueError):
            self.capture(issuance=envelope, expected_issuance_sha256=digest(envelope))

    def test_purpose_scope_recipient_and_clock_are_separate_constraints(self):
        for changes in ({'scope':'owned'}, {'account':'000000000000'}, {'region':'eu-west-1'},
                        {'audience':'other-review'}, {'at':'2026-11-22T12:10:00Z'}):
            with self.subTest(changes=changes), self.assertRaises(ValueError):
                self.verify(**changes)
        policy = copy.deepcopy(self.issuer_policy)
        policy['authority']['purpose'] = fixture.task_capture.PURPOSE
        with self.assertRaises(ValueError):
            self.verify(policy=policy)

    def test_revocation_retirement_key_lifetime_and_maximum_are_enforced(self):
        for state in ('retired', 'revoked'):
            policy = copy.deepcopy(self.issuer_policy)
            policy['authority']['keys'][0]['state'] = state
            if state == 'retired':
                self.assertTrue(self.verify(policy=policy)['task_signature_verified'])
            else:
                with self.assertRaises(ValueError): self.verify(policy=policy)
            with self.assertRaises(ValueError):
                issuance.issue_task(self.request_data, encoded(policy), key_id='fixture-issuer', seed=self.issuer.encode(),
                    **(self.selected | {'expected_policy_sha256':digest(encoded(policy))}))
        for field, value in (('max_validity_seconds', 30), ('not_after', '2026-11-22T12:05:00Z')):
            policy = copy.deepcopy(self.issuer_policy)
            target = policy['authority'] if field == 'max_validity_seconds' else policy['authority']['keys'][0]
            target[field] = value
            with self.assertRaises(ValueError): self.verify(policy=policy)

    def test_envelope_exact_fields_duplicate_keys_and_signature_domain(self):
        for value in (self.envelope | {'schema_version':True}, self.envelope | {'extra':True},
                      self.envelope | {'purpose':fixture.task_capture.PURPOSE}):
            with self.subTest(fields=list(value)), self.assertRaises(ValueError): self.verify(envelope=value)
        raw = encoded(self.envelope).replace(b'"schema_version": 1', b'"schema_version": 1, "schema_version": 1')
        with self.assertRaises(ValueError):
            issuance.verify_task(self.request_data, raw, self.issuer_data,
                                 expected_issuance_sha256=digest(raw), **self.selected)

    def test_cli_issues_from_private_seed_then_verifies_complete_capture(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            values = dict(export=self.export, roster=self.roster, request=self.request_data,
                          issuer_policy=self.issuer_data, claim=encoded(self.claim), collector_policy=self.policy_data)
            for name, raw in values.items(): (root/name).write_bytes(raw)
            seed = root/'seed'; seed.write_bytes(self.issuer.encode()); seed.chmod(0o600)
            common = dict(expected_request_sha256=digest(self.request_data), expected_issuer_policy_sha256=digest(self.issuer_data),
                expected_task_id=self.request['task_id'], scope='synthetic', account='111122223333',
                region='us-east-1', audience='fixture-review', at=self.settings['at'])
            flags = [part for key, value in common.items() for part in ('--'+key.replace('_','-'), value)]
            issue_args = ['issue', str(root/'request'), str(root/'issuer_policy'), '--key-id','fixture-issuer',
                          '--seed-file',str(seed), '--output',str(root/'issuance'), *flags]
            stdout, stderr = StringIO(), StringIO()
            with redirect_stdout(stdout), redirect_stderr(stderr): self.assertEqual(issuance.main(issue_args),0)
            self.assertEqual((root/'issuance').stat().st_mode & 0o777,0o600)
            self.assertNotIn(str(root), stdout.getvalue()); self.assertNotIn('signature_b64',stdout.getvalue())
            original = (root/'issuance').read_bytes()
            with redirect_stdout(StringIO()), redirect_stderr(StringIO()): self.assertEqual(issuance.main(issue_args),2)
            self.assertEqual((root/'issuance').read_bytes(),original)
            seed.chmod(0o644)
            args = issue_args.copy(); args[args.index(str(root/'issuance'))] = str(root/'bad-issuance')
            with redirect_stdout(StringIO()), redirect_stderr(StringIO()): self.assertEqual(issuance.main(args),2)
            self.assertFalse((root/'bad-issuance').exists())
            verify_args = ['verify',*(str(root/name) for name in ('export','roster','request','issuance','issuer_policy','claim','collector_policy')),
                '--expected-issuance-sha256',digest(original),'--expected-claim-sha256',digest(encoded(self.claim)),
                '--expected-collector-policy-sha256',digest(self.policy_data),'--output',str(root/'review'),*flags]
            with redirect_stdout(StringIO()), redirect_stderr(StringIO()): self.assertEqual(issuance.main(verify_args),0)
            self.assertTrue(json.loads((root/'review').read_bytes())['task_issuance']['task_signature_verified'])

    def test_complete_ephemeral_key_demo(self):
        result = issuance.exercise()
        self.assertTrue(result['collector_substituted_task_rejected'])
