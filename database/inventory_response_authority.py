"""Attribute exact identity-response bytes under a separately selected scoped key policy."""

import argparse
import base64
import hashlib
import json
from pathlib import Path
import sqlite3
import sys

from database.ec2_history_approval import _crypto, _decode, _file, _identifier, _json, _policy, _time
from database.ec2_review_history import _check_digest
from database.inventory_identity_responses import (
    MAX_REPORT_BYTES, MAX_RESPONSE_BYTES, _digest, _json as canonical,
    _publish_json, reconcile,
)
from engine.discovery.osquery_collector import _read

PURPOSE = 'zero-shadow-identity-response-authority-v1'
DOMAIN = PURPOSE.encode('ascii') + b'\x00'
MAX_AUTHORITY_BYTES = 64 * 1024
MAX_ATTESTATION_BYTES = 4096
PINS = ('database_sha256', 'original_export_sha256', 'identity_review_sha256')
FIELDS = {'schema_version', 'purpose', 'audience', 'key_id', 'response_sha256',
          'issued_at', 'expires_at', 'signature_b64', *PINS}


def _enrollment(data, pin, audience, key_id, at, *, signing=False):
    _check_digest(pin)
    if type(data) is not bytes or _digest(data) != pin:
        raise ValueError('independent authority enrollment pin required')
    value = _json(data, MAX_AUTHORITY_BYTES)
    if (set(value) != {'schema_version', 'purpose', 'key_policy', *PINS} or
            type(value['schema_version']) is not int or value['schema_version'] != 1 or value['purpose'] != PURPOSE):
        raise ValueError('unsupported scoped authority enrollment')
    for field in PINS:
        _check_digest(value[field])
    policy = canonical(value['key_policy'])
    key, maximum = _policy(policy, _digest(policy), audience, key_id, at, signing=signing, purpose=PURPOSE)
    return value, key, maximum


def _context(value, enrollment, key, maximum, audience, at):
    if (type(value) is not dict or set(value) != FIELDS or type(value['schema_version']) is not int or
            value['schema_version'] != 1 or value['purpose'] != PURPOSE or value['audience'] != audience):
        raise ValueError('unsupported response attestation or audience')
    _identifier(value['key_id'])
    _check_digest(value['response_sha256'])
    if any(value[field] != enrollment[field] for field in PINS):
        raise ValueError('response revision is outside enrolled scope')
    issued, expires, now = _time(value['issued_at']), _time(value['expires_at']), _time(at)
    if (not issued <= now < expires or not 0 < (expires - issued).total_seconds() <= maximum or
            issued < _time(key['not_before']) or expires > _time(key['not_after'])):
        raise ValueError('response attestation is outside its allowed window')


def _message(value):
    return DOMAIN + canonical({k:v for k,v in value.items() if k != 'signature_b64'})


def _reproduce(database, export_data, response_data, enrollment, key_id, expected_response_sha256):
    report = reconcile(database, export_data, response_data,
        expected_database_sha256=enrollment['database_sha256'], expected_response_sha256=expected_response_sha256)
    responses = _json(response_data, MAX_RESPONSE_BYTES)
    if any(responses[field] != enrollment[field] for field in PINS):
        raise ValueError('complete response revision differs from enrolled scope')
    supplied = [group['response'] for group in report['groups'] if group['response'] is not None]
    if not supplied or any(item['reviewer_ref'] != key_id for item in supplied):
        raise ValueError('every supplied response must name this enrolled reviewer key')
    return report


def sign_response(database, export_data, response_data, *, enrollment_data, expected_enrollment_sha256,
                  expected_response_sha256, audience, key_id, seed, issued_at, expires_at, at):
    enrollment, key, maximum = _enrollment(enrollment_data, expected_enrollment_sha256, audience, key_id, at, signing=True)
    value = dict(schema_version=1, purpose=PURPOSE, audience=audience, key_id=key_id,
        response_sha256=expected_response_sha256, issued_at=issued_at, expires_at=expires_at, signature_b64='',
        **{field:enrollment[field] for field in PINS})
    _context(value, enrollment, key, maximum, audience, at)
    SigningKey, _ = _crypto()
    if type(seed) is not bytes or len(seed) != 32:
        raise ValueError('private 32-byte seed required')
    signer = SigningKey(seed)
    if signer.verify_key.encode() != _decode(key['public_key_b64'], 32):
        raise ValueError('seed does not match enrolled reviewer key')
    _reproduce(database, export_data, response_data, enrollment, key_id, expected_response_sha256)
    value['signature_b64'] = base64.b64encode(signer.sign(_message(value)).signature).decode('ascii')
    return value


def verify_response(database, export_data, response_data, attestation_data, *, enrollment_data,
                    expected_enrollment_sha256, expected_response_sha256, audience, at):
    value = _json(attestation_data, MAX_ATTESTATION_BYTES)
    if set(value) != FIELDS:
        raise ValueError('unsupported response attestation')
    enrollment, key, maximum = _enrollment(enrollment_data, expected_enrollment_sha256,
        audience, value['key_id'], at)
    _context(value, enrollment, key, maximum, audience, at)
    if value['response_sha256'] != expected_response_sha256 or _digest(response_data) != expected_response_sha256:
        raise ValueError('attestation does not name independently selected response bytes')
    _, VerifyKey = _crypto()
    from nacl.exceptions import BadSignatureError
    try:
        VerifyKey(_decode(key['public_key_b64'], 32)).verify(_message(value), _decode(value['signature_b64'], 64))
    except BadSignatureError:
        raise ValueError('response signature did not verify') from None
    report = _reproduce(database, export_data, response_data, enrollment, value['key_id'], expected_response_sha256)
    return dict(schema_version=1, report_type='enrolled-identity-response-review', response_review=report,
        enrollment_sha256=expected_enrollment_sha256, attestation_sha256=_digest(attestation_data),
        response_sha256=expected_response_sha256, enrolled_key_verified=True, reviewer_identity_verified=False,
        source_truth_verified=False, correlation_changed=False, automatic_action=False,
        interpretation='The separately selected policy authorizes this signing key for this exact reproduced review. '
            'All supplied hypotheses name that key. Omitted groups remain awaiting response. '
            'Key attribution does not identify a human, corroborate a host, resolve identity or authorize changes. '
            'Policy distribution, current revocation and globally latest response state are not established. '
            'The nested original review remains an unauthenticated-label view; this outer record adds key attribution only.')


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    commands = parser.add_subparsers(dest='command', required=True)
    commands.add_parser('demo', allow_abbrev=False)
    for mode in ('sign', 'verify'):
        sub = commands.add_parser(mode, allow_abbrev=False)
        sub.add_argument('database', type=Path)
        for name in ('export', 'responses', 'enrollment', 'output'):
            sub.add_argument('--' + name, required=True, type=Path)
        for name in ('expected-enrollment-sha256', 'expected-response-sha256', 'audience', 'at'):
            sub.add_argument('--' + name, required=True)
        if mode == 'sign':
            sub.add_argument('--seed-file', required=True, type=Path)
            for name in ('key-id', 'issued-at', 'expires-at'):
                sub.add_argument('--' + name, required=True)
        else:
            sub.add_argument('--attestation', required=True, type=Path)
    args = parser.parse_args(argv)
    try:
        if args.command == 'demo':
            from engine.demo_response_authority import exercise
            result = exercise()
        else:
            shared = dict(enrollment_data=_file(args.enrollment, MAX_AUTHORITY_BYTES),
                expected_enrollment_sha256=args.expected_enrollment_sha256,
                expected_response_sha256=args.expected_response_sha256, audience=args.audience, at=args.at)
            # Reject untrusted enrollment before opening retained assessment/export inputs.
            if args.command == 'sign':
                _enrollment(shared['enrollment_data'], args.expected_enrollment_sha256,
                    args.audience, args.key_id, args.at, signing=True)
            else:
                attestation_data = _file(args.attestation, MAX_ATTESTATION_BYTES)
                candidate = _json(attestation_data, MAX_ATTESTATION_BYTES)
                _enrollment(shared['enrollment_data'], args.expected_enrollment_sha256,
                    args.audience, candidate['key_id'], args.at)
            data = _read(args.export)
            responses = _file(args.responses, MAX_RESPONSE_BYTES)
            if args.command == 'sign':
                value = sign_response(args.database, data, responses, **shared, key_id=args.key_id,
                    seed=_file(args.seed_file, 32, private=True), issued_at=args.issued_at, expires_at=args.expires_at)
                pin = _publish_json(args.output, value, MAX_ATTESTATION_BYTES)
                result = dict(status='identity_response_attestation_created', output_sha256=pin)
            else:
                value = verify_response(args.database, data, responses, attestation_data, **shared)
                pin = _publish_json(args.output, value, MAX_REPORT_BYTES)
                result = dict(status='enrolled_identity_response_review_created', output_sha256=pin,
                    responded_group_count=value['response_review']['responded_group_count'],
                    awaiting_response_count=value['response_review']['awaiting_response_count'],
                    enrolled_key_verified=True, reviewer_identity_verified=False, correlation_changed=False)
    except (OSError, ValueError, TypeError, KeyError, sqlite3.DatabaseError, UnicodeError, RecursionError, OverflowError):
        print('error: enrolled identity response failed; check private originals, scope, policy pin, key and clock', file=sys.stderr)
        return 2
    print(json.dumps(result, sort_keys=True))
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
