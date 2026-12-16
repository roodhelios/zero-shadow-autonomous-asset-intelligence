"""Exercise native accepted-revision storage with synthetic evidence and ephemeral keys."""

import base64
from datetime import date, datetime, timezone
from pathlib import Path
import tempfile

from database.inventory_cli import store_export
from database.inventory_assessment_cli import retain_assessment
from database.inventory_identity_responses import prepare, _digest, _json
from database import inventory_response_authority as authority
from database import inventory_response_acceptance as acceptance


def inputs(root, *, return_signer=False):
    SigningKey, _ = authority._crypto()
    signer = SigningKey.generate()
    examples = Path(__file__).resolve().parents[1] / 'examples'
    original = examples / 'osquery-system-info-identity-review.json'
    export = original.read_bytes()
    discovery, assessment = root / 'discovery.sqlite', root / 'assessment.sqlite'
    store_export(original, discovery, scope='synthetic', observed_at=datetime(2026, 10, 23, tzinfo=timezone.utc))
    retain_assessment(discovery, (examples / 'inventory-findings.jsonl').read_bytes(),
        (examples / 'ownership-directory.json').read_bytes(), assessment, as_of=date(2026, 10, 23),
        assessed_at=datetime(2026, 10, 23, 1, tzinfo=timezone.utc), export_data=export)
    discovery.unlink()
    response = prepare(assessment, export, expected_database_sha256=_digest(assessment.read_bytes()))
    response['responses'][0].update(reviewer_ref='fixture-reviewer', disposition='request_recollection',
        note='Synthetic recollection request. Acceptance does not resolve identity.')
    enrollment = dict(schema_version=1, purpose=authority.PURPOSE,
        **{field:response[field] for field in authority.PINS}, key_policy=dict(schema_version=1,
            purpose=authority.PURPOSE, audience='fixture-recipient', max_validity_seconds=3600,
            keys=[dict(key_id='fixture-reviewer', public_key_b64=base64.b64encode(signer.verify_key.encode()).decode(),
                state='active', not_before='2026-12-15T00:00:00Z', not_after='2026-12-16T00:00:00Z')]))
    response_data, enrollment_data = _json(response), _json(enrollment)
    options = dict(enrollment_data=enrollment_data, expected_enrollment_sha256=_digest(enrollment_data),
        expected_response_sha256=_digest(response_data), audience='fixture-recipient', at='2026-12-15T12:00:00Z')
    attestation = authority.sign_response(assessment, export, response_data, **options, key_id='fixture-reviewer',
        seed=signer.encode(), issued_at=options['at'], expires_at='2026-12-15T13:00:00Z')
    result = dict(database=assessment, export_data=export, response_data=response_data,
        attestation_data=_json(attestation), **options)
    return (result, signer) if return_signer else result


def exercise():
    with tempfile.TemporaryDirectory(prefix='response-acceptance-demo-') as directory:
        root = Path(directory)
        arguments = inputs(root)
        before = arguments['database'].read_bytes()
        store = root / 'accepted.sqlite'
        acceptance.initialize(store)
        result = acceptance.accept_response(store, **arguments, expected_previous_sha256=None)
        receipt = acceptance.read_acceptance(store, expected_head_sha256=result['head_sha256'])
        try:
            acceptance.accept_response(store, **arguments, expected_previous_sha256=None)
        except ValueError:
            pass
        else:
            raise ValueError('stale predecessor accepted')
        if arguments['database'].read_bytes() != before or receipt['revision_count'] != 1:
            raise ValueError('assessment or acceptance differs')
    return dict(status='identity_response_acceptance_exercise_passed', accepted_revisions=1,
        stale_predecessor='rejected', native_sqlite=True, native_ed25519=True,
        stored_review_not_reverified=True, correlation_changed=False, automatic_action=False)
