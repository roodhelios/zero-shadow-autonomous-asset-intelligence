"""Team key grants bind exact proposals, not human consent or durable acceptance."""

import base64
import copy
from contextlib import redirect_stderr, redirect_stdout
from io import StringIO
import json
import unittest
from unittest.mock import patch

from database import inventory_task_authority as authority
from database import inventory_task_review as review
from tests import test_inventory_task_review as base


class TaskAuthorityTests(unittest.TestCase):
    packet = base.TaskReviewTests.packet
    response = base.TaskReviewTests.response

    def setUp(self):
        base.TaskReviewTests.setUp(self)
        SigningKey, _ = authority._crypto()
        self.signer = SigningKey.generate()
        self.packet_data = self.packet()
        self.response_data = self.response(self.packet_data, decision='accept_proposal')
        team = json.loads(self.packet_data)['response_template']['team_id']
        self.enrollment = dict(schema_version=1, purpose=authority.PURPOSE,
            packet_sha256=authority.digest(self.packet_data), team_id=team,
            key_policy=dict(schema_version=1, purpose=authority.PURPOSE, audience='fixture-recipient',
                max_validity_seconds=3600, keys=[dict(key_id='synthetic-reviewer',
                    public_key_b64=base64.b64encode(self.signer.verify_key.encode()).decode('ascii'),
                    state='active', not_before='2026-12-27T00:00:00Z', not_after='2026-12-28T00:00:00Z')]))
        self.enrollment_data = review._render(self.enrollment)
        self.shared = self.options | dict(expected_packet_sha256=authority.digest(self.packet_data),
            expected_response_sha256=authority.digest(self.response_data), enrollment_data=self.enrollment_data,
            expected_enrollment_sha256=authority.digest(self.enrollment_data),
            audience='fixture-recipient', at='2026-12-27T09:00:00Z')

    def sign(self, **changes):
        return authority.sign_response(self.database, self.original.read_bytes(), self.packet_data, self.response_data,
            **(self.shared | dict(key_id='synthetic-reviewer', seed=self.signer.encode(),
                issued_at='2026-12-27T09:00:00Z', expires_at='2026-12-27T10:00:00Z') | changes))

    def verify(self, data, **changes):
        return authority.verify_response(self.database, self.original.read_bytes(), self.packet_data,
            self.response_data, data, **(self.shared | dict(expected_attestation_sha256=authority.digest(data)) | changes))

    def test_native_signature_and_full_replay_keep_all_decisions_and_assessment_unchanged(self):
        for decision in ('accept_proposal', 'decline_proposal', 'needs_information'):
            self.response_data = self.response(self.packet_data, decision=decision)
            self.shared['expected_response_sha256'] = authority.digest(self.response_data)
            signed = review._render(self.sign()); checked = self.verify(signed)
            self.assertTrue(checked['enrolled_team_key_verified'])
            self.assertEqual(checked['response_review']['supplied_decision'], decision)
            self.assertEqual(checked['supplied_response']['reviewer_ref'], 'synthetic-reviewer')
            for key in ('reviewer_identity_verified', 'team_consent_verified', 'accepted_ownership', 'remediation_performed'):
                self.assertFalse(checked[key])
        self.assertEqual(self.database.read_bytes(), self.before)

    def test_revoked_wrong_team_packet_purpose_and_audience_reject(self):
        data = review._render(self.sign())
        edits = []
        for key, value in [('team_id', 'other-team'), ('packet_sha256', '0'*64), ('purpose', 'other-purpose')]:
            edits.append(self.enrollment | {key:value})
        revoked = copy.deepcopy(self.enrollment); revoked['key_policy']['keys'][0]['state'] = 'revoked'; edits.append(revoked)
        malformed = copy.deepcopy(self.enrollment); malformed['key_policy']['keys'].append({'key_id':'invalid'}); edits.append(malformed)
        for value in edits:
            raw = review._render(value)
            with self.assertRaises(ValueError):
                self.verify(data, enrollment_data=raw, expected_enrollment_sha256=authority.digest(raw))
        with self.assertRaises(ValueError): self.verify(data, audience='different-recipient')
        with self.assertRaises(ValueError): self.sign(seed=authority._crypto()[0].generate().encode())

    def test_validity_boundary_and_policy_maximum(self):
        data = review._render(self.sign())
        self.verify(data, at='2026-12-27T09:00:00Z')
        self.verify(data, at='2026-12-27T09:59:59Z')
        for at in ('2026-12-27T08:59:59Z', '2026-12-27T10:00:00Z', '2026-12-28T00:00:00Z'):
            with self.assertRaises(ValueError): self.verify(data, at=at)
        for end in ('2026-12-27T09:00:00Z', '2026-12-27T10:00:01Z'):
            with self.assertRaises(ValueError): self.sign(expires_at=end)
        retired = copy.deepcopy(self.enrollment); retired['key_policy']['keys'][0]['state']='retired'
        raw = review._render(retired)
        with self.assertRaises(ValueError):
            self.sign(enrollment_data=raw, expected_enrollment_sha256=authority.digest(raw))

    def test_independent_pins_precede_parse_and_replay(self):
        signed = review._render(self.sign())
        with patch.object(authority, '_json', side_effect=AssertionError('must not parse')):
            for field in ('expected_enrollment_sha256', 'expected_attestation_sha256',
                          'expected_packet_sha256', 'expected_response_sha256'):
                with self.subTest(field=field), self.assertRaises(ValueError):
                    self.verify(signed, **{field:'0'*64})

    def test_signature_and_changed_response_reject_before_assessment_replay(self):
        value = self.sign(); value['signature_b64'] = base64.b64encode(b'\x00'*64).decode()
        with patch.object(authority, '_reproduce', side_effect=AssertionError('must not replay')):
            with self.assertRaises(ValueError): self.verify(review._render(value))
        signed = review._render(self.sign())
        self.response_data = self.response(self.packet_data, note='Changed supplied note.')
        self.shared['expected_response_sha256'] = authority.digest(self.response_data)
        with self.assertRaises(ValueError): self.verify(signed)

    def test_signed_claim_cannot_bypass_packet_replay_or_key_reference(self):
        value = self.sign()
        packet = json.loads(self.packet_data); packet['selected_item']['priority'] = 'P3'
        self.packet_data = review._render(packet)
        self.response_data = self.response(self.packet_data, decision='accept_proposal')
        self.enrollment['packet_sha256'] = authority.digest(self.packet_data)
        raw = review._render(self.enrollment)
        self.shared.update(expected_packet_sha256=authority.digest(self.packet_data),
            expected_response_sha256=authority.digest(self.response_data), enrollment_data=raw,
            expected_enrollment_sha256=authority.digest(raw))
        value.update(packet_sha256=self.shared['expected_packet_sha256'],
            response_sha256=self.shared['expected_response_sha256'], enrollment_sha256=authority.digest(raw))
        value['signature_b64'] = base64.b64encode(self.signer.sign(authority._message(value)).signature).decode()
        with self.assertRaises(ValueError): self.verify(review._render(value))
        # Restore the actual packet, then a response naming another reviewer must fail signing.
        self.packet_data = self.output.read_bytes()
        self.response_data = self.response(self.packet_data, reviewer_ref='different-reviewer')
        self.enrollment['packet_sha256'] = authority.digest(self.packet_data); raw=review._render(self.enrollment)
        self.shared.update(expected_packet_sha256=authority.digest(self.packet_data),
            expected_response_sha256=authority.digest(self.response_data), enrollment_data=raw,
            expected_enrollment_sha256=authority.digest(raw))
        with self.assertRaises(ValueError): self.sign()

    def test_retained_report_reproduces_all_fields_and_rejects_repinned_edits(self):
        signed=review._render(self.sign()); raw=review._render(self.verify(signed))
        def check(data, **changes):
            return authority.check_retained_review(self.database,self.original.read_bytes(),
                self.packet_data,self.response_data,signed,data,expected_report_sha256=authority.digest(data),
                **(self.shared | dict(expected_attestation_sha256=authority.digest(signed)) | changes))
        result=check(raw)
        self.assertEqual(result['status'],'retained_task_authority_review_reproduced')
        self.assertFalse(result['accepted_ownership'])
        for key,value in [('accepted_ownership',True),('supplied_response',{}),
                          ('verified_at_selected_clock','2026-12-27T09:01:00Z'),('extra','ignored')]:
            edited=json.loads(raw);edited[key]=value
            with self.subTest(key=key),self.assertRaises(ValueError):check(review._render(edited))
        with self.assertRaises(ValueError):check(raw,at='2026-12-27T09:01:00Z')
        with self.assertRaises(ValueError):check(raw,at='2026-12-27T10:00:00Z')
        with patch.object(authority,'verify_response',side_effect=AssertionError('must not replay')):
            with self.assertRaises(ValueError):
                authority.check_retained_review(None,b'',b'',b'',b'',raw,expected_report_sha256='0'*64)
        self.assertEqual(self.database.read_bytes(),self.before)

    def test_real_cli_private_publication_and_redacted_errors(self):
        seed = self.root/'seed'; seed.write_bytes(self.signer.encode()); seed.chmod(0o600)
        response = self.root/'response.json'; response.write_bytes(self.response_data)
        enrollment = self.root/'enrollment.json'; enrollment.write_bytes(self.enrollment_data)
        attestation, output = self.root/'attestation.json', self.root/'verified.json'
        common = [str(self.database), '--export', str(self.original), '--packet', str(self.output),
            '--response', str(response), '--enrollment', str(enrollment),
            '--expected-database-sha256', self.pin, '--expected-packet-sha256', authority.digest(self.packet_data),
            '--expected-response-sha256', authority.digest(self.response_data),
            '--expected-enrollment-sha256', authority.digest(self.enrollment_data),
            '--audience', 'fixture-recipient', '--as-of', '2026-11-15', '--finding', self.finding,
            '--at', '2026-12-27T09:00:00Z']
        with redirect_stdout(StringIO()):
            self.assertEqual(authority.main(['sign', *common, '--seed-file', str(seed),
                '--key-id', 'synthetic-reviewer', '--issued-at', '2026-12-27T09:00:00Z',
                '--expires-at', '2026-12-27T10:00:00Z', '--output', str(attestation)]), 0)
        args = ['verify', *common, '--attestation', str(attestation),
            '--expected-attestation-sha256', authority.digest(attestation.read_bytes()), '--output', str(output)]
        with redirect_stdout(StringIO()) as out:
            self.assertEqual(authority.main(args), 0)
        receipt = json.loads(out.getvalue()); self.assertTrue(receipt['enrolled_team_key_verified'])
        before_files={p.name:p.read_bytes() for p in self.root.iterdir() if p.is_file()}
        check=['check',*common,'--attestation',str(attestation),
            '--expected-attestation-sha256',authority.digest(attestation.read_bytes()),
            '--report',str(output),'--expected-report-sha256',authority.digest(output.read_bytes())]
        with redirect_stdout(StringIO()) as checked:
            self.assertEqual(authority.main(check),0)
        self.assertEqual(json.loads(checked.getvalue())['status'],'retained_task_authority_review_reproduced')
        self.assertEqual({p.name:p.read_bytes() for p in self.root.iterdir() if p.is_file()},before_files)
        for private in ('synthetic-reviewer',self.finding,str(self.root)):
            self.assertNotIn(private,checked.getvalue())

        for private in ('synthetic-reviewer', self.finding, str(self.root)):
            self.assertNotIn(private, out.getvalue())
        for path in (attestation, output): self.assertEqual(path.stat().st_mode & 0o777, 0o600)
        before = output.read_bytes()
        with redirect_stdout(StringIO()) as out, redirect_stderr(StringIO()) as err:
            self.assertEqual(authority.main(args), 2)
        self.assertEqual(out.getvalue(), ''); self.assertNotIn(str(self.root), err.getvalue())
        self.assertEqual(output.read_bytes(), before); self.assertEqual(self.database.read_bytes(), self.before)


if __name__ == '__main__': unittest.main()
