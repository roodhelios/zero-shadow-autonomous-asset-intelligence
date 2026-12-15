"""Scoped signature attribution must retain replay and unresolved identity boundaries."""

import base64
from contextlib import redirect_stderr, redirect_stdout
from io import StringIO
import json
from pathlib import Path
import sqlite3
import subprocess
import sys
import unittest
from unittest.mock import patch

from database import inventory_response_authority as authority
from database.inventory_identity_responses import prepare, _digest, _json
from tests import test_inventory_identity_review as fixture

ROOT = fixture.ROOT


class AuthorityTests(unittest.TestCase):
    def setUp(self):
        fixture.IdentityReviewTests.setUp(self)
        SigningKey, _ = authority._crypto()
        self.signer = SigningKey.generate()
        self.response = prepare(self.database, self.original, expected_database_sha256=self.pin)
        self.response['responses'][0].update(reviewer_ref='fixture-reviewer', disposition='request_recollection',
            note='Synthetic request for recollection, not host verification.')
        self.responses = _json(self.response)
        self.enrollment = dict(schema_version=1, purpose=authority.PURPOSE,
            **{field:self.response[field] for field in authority.PINS}, key_policy=dict(schema_version=1,
                purpose=authority.PURPOSE, audience='fixture-recipient', max_validity_seconds=3600,
                keys=[dict(key_id='fixture-reviewer', public_key_b64=base64.b64encode(self.signer.verify_key.encode()).decode(),
                    state='active', not_before='2026-12-15T00:00:00Z', not_after='2026-12-16T00:00:00Z')]))
        self.at = '2026-12-15T12:00:00Z'

    def options(self, **changes):
        data = _json(self.enrollment)
        return dict(enrollment_data=data, expected_enrollment_sha256=_digest(data),
            expected_response_sha256=_digest(self.responses), audience='fixture-recipient', at=self.at) | changes

    def sign(self, **changes):
        return authority.sign_response(self.database, self.original, self.responses,
            **(self.options() | dict(key_id='fixture-reviewer', seed=self.signer.encode(),
                issued_at=self.at, expires_at='2026-12-15T13:00:00Z') | changes))

    def verify(self, value, **changes):
        with patch('socket.socket', side_effect=AssertionError('network forbidden')):
            return authority.verify_response(self.database, self.original, self.responses, _json(value),
                **self.options(**changes))

    def test_real_signature_full_replay_and_no_identity_outcome_claim(self):
        value = self.sign()
        report = self.verify(value)
        self.assertTrue(report['enrolled_key_verified'])
        self.assertEqual(report['response_review']['groups'][0]['original_rows'], [2, 3])
        self.assertEqual(report['response_review']['responded_group_count'], 1)
        for key in ('reviewer_identity_verified', 'source_truth_verified', 'correlation_changed', 'automatic_action'):
            self.assertFalse(report[key])
        self.assertEqual(self.database.read_bytes(), self.before)
        self.assertEqual(report, self.verify(value))

    def test_pin_scope_recipient_and_every_policy_entry_are_checked(self):
        value = self.sign()
        for change in (dict(expected_enrollment_sha256='0' * 64), dict(audience='another-recipient'),
                       dict(expected_response_sha256='0' * 64)):
            with patch.object(authority, '_reproduce', side_effect=AssertionError('must reject before SQL')):
                with self.assertRaises(ValueError):
                    self.verify(value, **change)
        for field in authority.PINS:
            original = self.enrollment[field]
            self.enrollment[field] = '0' * 64
            with self.assertRaises(ValueError):
                self.verify(value)
            self.enrollment[field] = original
        key = self.enrollment['key_policy']['keys'][0]
        self.enrollment['key_policy']['keys'].append(dict(key, key_id='other-reviewer', public_key_b64='bad'))
        with self.assertRaises(ValueError):
            self.verify(value)

    def test_revoked_retired_future_expired_and_overlong_windows(self):
        value = self.sign()
        key = self.enrollment['key_policy']['keys'][0]
        key['state'] = 'revoked'
        with self.assertRaises(ValueError):
            self.verify(value)
        key['state'] = 'retired'
        self.assertTrue(self.verify(value)['enrolled_key_verified'])
        with self.assertRaises(ValueError):
            self.sign()
        key['state'] = 'active'
        for at in ('2026-12-15T11:59:59Z', '2026-12-15T13:00:00Z', '2026-12-16T00:00:00Z'):
            with self.assertRaises(ValueError):
                self.verify(value, at=at)
        for issued, expires in (('2026-12-15T12:00:00Z','2026-12-15T14:00:00Z'),
                                ('2026-12-14T23:59:59Z','2026-12-15T12:01:00Z')):
            with self.assertRaises(ValueError):
                self.sign(issued_at=issued, expires_at=expires)

    def test_tampering_key_substitution_and_foreign_purpose_reject_before_replay(self):
        value = self.sign()
        for field, changed in [('signature_b64',base64.b64encode(bytes(64)).decode()),
                               ('purpose','zero-shadow-ec2-history-approval-v1'), ('schema_version',True),
                               ('key_id','unknown-reviewer'), ('unexpected',True)]:
            with patch.object(authority, '_reproduce', side_effect=AssertionError('must reject before SQL')):
                with self.assertRaises(ValueError):
                    self.verify(dict(value, **{field:changed}))
        SigningKey, _ = authority._crypto()
        other = SigningKey.generate()
        with self.assertRaises(ValueError):
            self.sign(seed=other.encode())
        self.enrollment['key_policy']['keys'][0]['public_key_b64'] = base64.b64encode(other.verify_key.encode()).decode()
        with self.assertRaises(ValueError):
            self.verify(value)

    def test_cannot_sign_other_labels_empty_responses_or_partial_groups(self):
        for change in (dict(reviewer_ref='other-reviewer'), dict(original_rows=[2])):
            response = json.loads(_json(self.response))
            response['responses'][0].update(change)
            self.responses = _json(response)
            with self.assertRaises(ValueError):
                self.sign()
        self.responses = _json(dict(self.response, responses=[]))
        with self.assertRaises(ValueError):
            self.sign()

    def test_signed_hypothesis_still_requires_complete_assessment_replay(self):
        value = self.sign()
        with sqlite3.connect(self.database) as connection:
            connection.execute('DROP TRIGGER remediation_plans_no_update')
            connection.execute("UPDATE remediation_plans SET priority='P3'")
        with self.assertRaises(ValueError):
            self.verify(value)
        self.enrollment['database_sha256'] = _digest(self.database.read_bytes())
        self.response['database_sha256'] = self.enrollment['database_sha256']
        self.responses = _json(self.response)
        with self.assertRaises(ValueError):
            self.sign()

    def test_cli_sign_verify_private_output_no_overwrite_and_sanitized_failure(self):
        seed, responses, enrollment, attestation, report = [self.root / name for name in
            ('seed', 'responses.json', 'enrollment.json', 'attestation.json', 'report.json')]
        for path, data in ((seed,self.signer.encode()), (responses,self.responses), (enrollment,_json(self.enrollment))):
            path.write_bytes(data)
            path.chmod(0o600)
        shared = [str(self.database), '--export',str(self.source), '--responses',str(responses),
            '--enrollment',str(enrollment), '--expected-enrollment-sha256',_digest(enrollment.read_bytes()),
            '--expected-response-sha256',_digest(self.responses), '--audience','fixture-recipient','--at',self.at]
        with redirect_stdout(StringIO()):
            self.assertEqual(authority.main(['sign',*shared,'--seed-file',str(seed),'--key-id','fixture-reviewer',
                '--issued-at',self.at,'--expires-at','2026-12-15T13:00:00Z','--output',str(attestation)]),0)
        command = ['verify',*shared,'--attestation',str(attestation),'--output',str(report)]
        with redirect_stdout(StringIO()) as out:
            self.assertEqual(authority.main(command),0)
        self.assertNotIn('fixture-reviewer',out.getvalue())
        self.assertNotIn('shared.example.test',out.getvalue())
        self.assertEqual(report.stat().st_mode & 0o777,0o600)
        before = report.read_bytes()
        with redirect_stdout(StringIO()), redirect_stderr(StringIO()):
            self.assertEqual(authority.main(command),2)
        self.assertEqual(report.read_bytes(),before)
        report.unlink()
        seed.chmod(0o644)
        with redirect_stdout(StringIO()) as out, redirect_stderr(StringIO()) as err:
            self.assertEqual(authority.main(['sign',*shared,'--seed-file',str(seed),'--key-id','fixture-reviewer',
                '--issued-at',self.at,'--expires-at','2026-12-15T13:00:00Z','--output',str(report)]),2)
        self.assertEqual(out.getvalue(),'')
        self.assertNotIn(str(self.root),err.getvalue())
        self.assertFalse(report.exists())

    def test_response_edit_and_malformed_or_oversized_enrollment_reject(self):
        value = self.sign()
        edited = json.loads(self.responses)
        edited['responses'][0]['note'] = 'Changed synthetic explanation.'
        self.responses = _json(edited)
        with patch.object(authority, '_reproduce', side_effect=AssertionError('must reject before SQL')):
            with self.assertRaises(ValueError):
                self.verify(value)
        original = _json(self.enrollment)
        for data in (original[:-1], b'{"schema_version":1,"schema_version":1}', b' ' * (authority.MAX_AUTHORITY_BYTES + 1)):
            with self.assertRaises(ValueError):
                self.verify(value, enrollment_data=data, expected_enrollment_sha256=_digest(data))

    def test_root_demo_and_help_without_optional_imports(self):
        child = subprocess.run([sys.executable,'-m','engine','inventory','enrolled-responses','demo'],
            cwd=ROOT,capture_output=True,text=True,timeout=30)
        self.assertEqual(child.returncode,0,child.stderr)
        self.assertTrue(json.loads(child.stdout)['native_ed25519'])
        help_result = subprocess.run([sys.executable,'-S','-m','engine','inventory','enrolled-responses','--help'],
            cwd=ROOT,capture_output=True,text=True,timeout=10)
        self.assertEqual(help_result.returncode,0,help_result.stderr)


if __name__ == '__main__':
    unittest.main()
