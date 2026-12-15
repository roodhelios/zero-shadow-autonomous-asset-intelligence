"""Exercise scoped reviewer attribution with native SQLite and ephemeral Ed25519 keys."""

import base64
from contextlib import redirect_stdout
from datetime import date, datetime, timezone
from io import StringIO
import json
from pathlib import Path
import tempfile

from database.inventory_cli import store_export
from database.inventory_assessment_cli import retain_assessment
from database.inventory_identity_responses import prepare, _digest, _json
from database import inventory_response_authority as authority


def exercise():
    SigningKey, _ = authority._crypto()
    signer = SigningKey.generate()
    examples = Path(__file__).resolve().parents[1] / 'examples'
    original = examples / 'osquery-system-info-identity-review.json'
    export = original.read_bytes()
    with tempfile.TemporaryDirectory(prefix='response-authority-demo-') as temporary:
        root = Path(temporary)
        discovery, assessment = root / 'discovery.sqlite', root / 'assessment.sqlite'
        store_export(original, discovery, scope='synthetic', observed_at=datetime(2026, 10, 23, tzinfo=timezone.utc))
        retain_assessment(discovery, (examples / 'inventory-findings.jsonl').read_bytes(),
            (examples / 'ownership-directory.json').read_bytes(), assessment, as_of=date(2026, 10, 23),
            assessed_at=datetime(2026, 10, 23, 1, tzinfo=timezone.utc), export_data=export)
        discovery.unlink()
        before = assessment.read_bytes()
        response = prepare(assessment, export, expected_database_sha256=_digest(before))
        response['responses'][0].update(reviewer_ref='fixture-reviewer', disposition='request_recollection',
            note='Synthetic request to recollect authorized claims. No identity conclusion.')
        enrollment = dict(schema_version=1, purpose=authority.PURPOSE,
            **{field:response[field] for field in authority.PINS}, key_policy=dict(schema_version=1,
                purpose=authority.PURPOSE, audience='fixture-recipient', max_validity_seconds=3600,
                keys=[dict(key_id='fixture-reviewer', public_key_b64=base64.b64encode(signer.verify_key.encode()).decode(),
                    state='active', not_before='2026-12-15T00:00:00Z', not_after='2026-12-16T00:00:00Z')]))
        response_data, enrollment_data = _json(response), _json(enrollment)
        for name, data in [('responses.json', response_data), ('enrollment.json', enrollment_data), ('seed', signer.encode())]:
            path = root / name
            path.write_bytes(data)
            path.chmod(0o600)
        attestation, report = root / 'attestation.json', root / 'review.json'
        shared = [str(assessment), '--export', str(original), '--responses', str(root / 'responses.json'),
            '--enrollment', str(root / 'enrollment.json'), '--expected-enrollment-sha256', _digest(enrollment_data),
            '--expected-response-sha256', _digest(response_data), '--audience', 'fixture-recipient',
            '--at', '2026-12-15T12:00:00Z']
        with redirect_stdout(StringIO()):
            code = authority.main(['sign', *shared, '--seed-file', str(root / 'seed'), '--key-id', 'fixture-reviewer',
                '--issued-at', '2026-12-15T12:00:00Z', '--expires-at', '2026-12-15T13:00:00Z', '--output', str(attestation)])
        if code != 0:
            raise ValueError('native response signing failed')
        with redirect_stdout(StringIO()):
            code = authority.main(['verify', *shared, '--attestation', str(attestation), '--output', str(report)])
        if code != 0:
            raise ValueError('native response verification failed')
        checked = json.loads(report.read_bytes())
        if checked['response_review']['responded_group_count'] != 1 or not checked['enrolled_key_verified']:
            raise ValueError('response attribution differs')
        for path in (attestation, report):
            if path.stat().st_mode & 0o777 != 0o600:
                raise ValueError('output is not private')
        revoked = json.loads(enrollment_data)
        revoked['key_policy']['keys'][0]['state'] = 'revoked'
        revoked_data = _json(revoked)
        try:
            authority.verify_response(assessment, export, response_data, attestation.read_bytes(),
                enrollment_data=revoked_data, expected_enrollment_sha256=_digest(revoked_data),
                expected_response_sha256=_digest(response_data), audience='fixture-recipient', at='2026-12-15T12:00:00Z')
        except ValueError:
            pass
        else:
            raise ValueError('revoked key accepted')
        if assessment.read_bytes() != before:
            raise ValueError('assessment changed')
    return dict(status='enrolled_identity_response_exercise_passed', responded_group_count=1,
        enrolled_key_verified=True, revoked_key='rejected', native_sqlite=True, native_ed25519=True,
        reviewer_identity_verified=False, correlation_changed=False, automatic_action=False)
