"""Verify task responses under a separately selected packet and team key grant."""

import argparse
import base64
from datetime import date
import hashlib
import json
from pathlib import Path
import sqlite3
import sys

from database.ec2_history_approval import _crypto, _decode, _file, _identifier, _json, _policy, _time
from database import inventory_task_review as review
from engine.discovery.osquery_collector import _publish, _read

PURPOSE = 'zero-shadow-task-response-authority-v1'
DOMAIN = PURPOSE.encode('ascii') + b'\x00'
MAX_ENROLLMENT_BYTES = 64 * 1024
MAX_ATTESTATION_BYTES = 4096
FIELDS = {'schema_version', 'purpose', 'audience', 'key_id', 'team_id', 'packet_sha256',
          'response_sha256', 'enrollment_sha256', 'issued_at', 'expires_at', 'signature_b64'}


def digest(data):
    return hashlib.sha256(data).hexdigest()


def _enrollment(data, pin, audience, key_id, at, *, signing=False):
    review._match(data, pin, MAX_ENROLLMENT_BYTES)
    value = _json(data, MAX_ENROLLMENT_BYTES)
    if (set(value) != {'schema_version', 'purpose', 'packet_sha256', 'team_id', 'key_policy'} or
            type(value['schema_version']) is not int or value['schema_version'] != 1 or value['purpose'] != PURPOSE):
        raise ValueError('exact scoped task enrollment required')
    _identifier(value['team_id'])
    # The selected packet digest is checked against actual bytes before replay.
    if type(value['packet_sha256']) is not str or len(value['packet_sha256']) != 64 or any(
            c not in '0123456789abcdef' for c in value['packet_sha256']):
        raise ValueError('packet digest required')
    policy = review._render(value['key_policy'])
    key, maximum = _policy(policy, digest(policy), audience, key_id, at, signing=signing, purpose=PURPOSE)
    return value, key, maximum


def _context(value, enrollment, key, maximum, audience, at, enrollment_pin):
    if (type(value) is not dict or set(value) != FIELDS or type(value['schema_version']) is not int or
            value['schema_version'] != 1 or value['purpose'] != PURPOSE or value['audience'] != audience or
            value['enrollment_sha256'] != enrollment_pin or
            value['packet_sha256'] != enrollment['packet_sha256'] or value['team_id'] != enrollment['team_id']):
        raise ValueError('attestation differs from selected team, packet or policy')
    issued, expires, now = _time(value['issued_at']), _time(value['expires_at']), _time(at)
    if (not issued <= now < expires or not 0 < (expires-issued).total_seconds() <= maximum or
            issued < _time(key['not_before']) or expires > _time(key['not_after'])):
        raise ValueError('task response is outside enrolled validity')


def _message(value):
    return DOMAIN + review._render({k:v for k,v in value.items() if k != 'signature_b64'})


def _reproduce(database, export_data, packet_data, response_data, enrollment, key_id, **options):
    result = review.verify_response(database, export_data, packet_data, response_data, **options)
    response = _json(response_data, review.MAX_RESPONSE_BYTES)
    if (options['expected_packet_sha256'] != enrollment['packet_sha256'] or
            response['team_id'] != enrollment['team_id'] or response['reviewer_ref'] != key_id):
        raise ValueError('response does not name the selected team and key')
    return result, response


def sign_response(database, export_data, packet_data, response_data, *, enrollment_data,
                  expected_enrollment_sha256, audience, key_id, seed, issued_at, expires_at, at, **options):
    enrollment, key, maximum = _enrollment(enrollment_data, expected_enrollment_sha256,
        audience, key_id, at, signing=True)
    value = dict(schema_version=1, purpose=PURPOSE, audience=audience, key_id=key_id,
        team_id=enrollment['team_id'], packet_sha256=options['expected_packet_sha256'],
        response_sha256=options['expected_response_sha256'], enrollment_sha256=expected_enrollment_sha256,
        issued_at=issued_at, expires_at=expires_at, signature_b64='')
    _context(value, enrollment, key, maximum, audience, at, expected_enrollment_sha256)
    SigningKey, _ = _crypto()
    if type(seed) is not bytes or len(seed) != 32:
        raise ValueError('private 32-byte signing seed required')
    signer = SigningKey(seed)
    if signer.verify_key.encode() != _decode(key['public_key_b64'], 32):
        raise ValueError('private seed differs from enrolled key')
    _reproduce(database, export_data, packet_data, response_data, enrollment, key_id, **options)
    value['signature_b64'] = base64.b64encode(signer.sign(_message(value)).signature).decode('ascii')
    return value


def verify_response(database, export_data, packet_data, response_data, attestation_data, *,
                    enrollment_data, expected_enrollment_sha256, expected_attestation_sha256,
                    audience, at, **options):
    review._match(enrollment_data, expected_enrollment_sha256, MAX_ENROLLMENT_BYTES)
    review._match(attestation_data, expected_attestation_sha256, MAX_ATTESTATION_BYTES)
    # These four document pins precede JSON parsing and assessment SQL.
    review._match(packet_data, options['expected_packet_sha256'], review.MAX_PACKET_BYTES)
    review._match(response_data, options['expected_response_sha256'], review.MAX_RESPONSE_BYTES)
    value = _json(attestation_data, MAX_ATTESTATION_BYTES)
    if set(value) != FIELDS:
        raise ValueError('exact task attestation required')
    enrollment, key, maximum = _enrollment(enrollment_data, expected_enrollment_sha256,
        audience, value['key_id'], at)
    _context(value, enrollment, key, maximum, audience, at, expected_enrollment_sha256)
    if value['packet_sha256'] != options['expected_packet_sha256'] or value['response_sha256'] != options['expected_response_sha256']:
        raise ValueError('attestation differs from independently selected response bytes')
    _, VerifyKey = _crypto()
    from nacl.exceptions import BadSignatureError
    try:
        VerifyKey(_decode(key['public_key_b64'], 32)).verify(_message(value), _decode(value['signature_b64'], 64))
    except BadSignatureError:
        raise ValueError('task response signature did not verify') from None
    result, response = _reproduce(database, export_data, packet_data, response_data,
                                  enrollment, value['key_id'], **options)
    return dict(schema_version=1, report_type='enrolled-task-response-review', response_review=result,
        supplied_response=response, enrollment_sha256=expected_enrollment_sha256,
        attestation_sha256=expected_attestation_sha256, audience=audience, key_id=value['key_id'],
        team_id=value['team_id'], verified_at_selected_clock=at, issued_at=value['issued_at'],
        expires_at=value['expires_at'], enrolled_team_key_verified=True,
        reviewer_identity_verified=False, team_consent_verified=False,
        accepted_ownership=False, remediation_performed=False,
        interpretation='The independently selected enrollment authorizes this key for this exact team and packet. '
            'Complete assessment and response replay passed. This does not authenticate a human, establish team '
            'consent, retain acceptance, dispatch work or perform remediation. Policy distribution, globally current '
            'revocation, trusted time and latest response state remain outside this check. Replay during validity is possible.')


def check_retained_review(database, export_data, packet_data, response_data, attestation_data,
                          report_data, *, expected_report_sha256, **options):
    """Reproduce every retained report field under independently selected evidence and clock."""
    review._match(report_data, expected_report_sha256, 64*1024)
    retained = _json(report_data, 64*1024)
    expected = verify_response(database, export_data, packet_data, response_data, attestation_data, **options)
    if review._render(retained) != review._render(expected):
        raise ValueError('complete retained task authority review did not reproduce')
    return dict(status='retained_task_authority_review_reproduced',
        report_sha256=expected_report_sha256, enrolled_team_key_verified=True,
        reviewer_identity_verified=False, team_consent_verified=False,
        accepted_ownership=False, remediation_performed=False)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    commands = parser.add_subparsers(dest='command', required=True)
    commands.add_parser('demo', allow_abbrev=False)
    for mode in ('sign', 'verify', 'check', 'record'):
        sub = commands.add_parser(mode, allow_abbrev=False)
        sub.add_argument('database', type=Path)
        for name in ('export', 'packet', 'response', 'enrollment'):
            sub.add_argument('--'+name, required=True, type=Path)
        for name in ('expected-database-sha256', 'expected-packet-sha256', 'expected-response-sha256',
                     'expected-enrollment-sha256', 'audience', 'at', 'as-of', 'finding'):
            sub.add_argument('--'+name, required=True)
        if mode in ('check', 'record'):
            sub.add_argument('--report', type=Path, required=True)
            sub.add_argument('--expected-report-sha256', required=True)
            if mode == 'record':
                sub.add_argument('--journal', type=Path, required=True)
                sub.add_argument('--expected-journal-id', required=True)
                sub.add_argument('--expected-head-sha256', required=True)
        else: sub.add_argument('--output', type=Path, required=True)
        if mode == 'sign':
            sub.add_argument('--seed-file', type=Path, required=True)
            for name in ('key-id', 'issued-at', 'expires-at'): sub.add_argument('--'+name, required=True)
        else:
            sub.add_argument('--attestation', type=Path, required=True)
            sub.add_argument('--expected-attestation-sha256', required=True)
    args = parser.parse_args(argv)
    try:
        if args.command == 'demo':
            from engine.demo_task_authority import exercise
            result = exercise()
        else:
            if args.command in ('check', 'record'):
                retained = _file(args.report, 64*1024)
                review._match(retained, args.expected_report_sha256, 64*1024)
            enrollment = _file(args.enrollment, MAX_ENROLLMENT_BYTES)
            review._match(enrollment, args.expected_enrollment_sha256, MAX_ENROLLMENT_BYTES)
            packet, response = _file(args.packet, review.MAX_PACKET_BYTES), _file(args.response, review.MAX_RESPONSE_BYTES)
            review._match(packet, args.expected_packet_sha256, review.MAX_PACKET_BYTES)
            review._match(response, args.expected_response_sha256, review.MAX_RESPONSE_BYTES)
            if args.command in ('verify', 'check', 'record'):
                attestation = _file(args.attestation, MAX_ATTESTATION_BYTES)
                review._match(attestation, args.expected_attestation_sha256, MAX_ATTESTATION_BYTES)
                key_id = _json(attestation, MAX_ATTESTATION_BYTES)['key_id']
            else:
                key_id = args.key_id
            # Reject untrusted policy before reading export or assessment data.
            _enrollment(enrollment, args.expected_enrollment_sha256, args.audience, key_id, args.at,
                        signing=args.command == 'sign')
            export = _read(args.export)
            options = dict(expected_database_sha256=args.expected_database_sha256,
                expected_packet_sha256=args.expected_packet_sha256, expected_response_sha256=args.expected_response_sha256,
                finding_id=args.finding, as_of=date.fromisoformat(args.as_of), enrollment_data=enrollment,
                expected_enrollment_sha256=args.expected_enrollment_sha256, audience=args.audience, at=args.at)
            if args.command in ('check', 'record'):
                if args.command == 'record':
                    from database.inventory_response_history import retain_review
                    result = retain_review(args.journal,args.database,export,packet,response,attestation,retained,
                        expected_journal_id=args.expected_journal_id,expected_head_sha256=args.expected_head_sha256,
                        expected_report_sha256=args.expected_report_sha256,
                        expected_attestation_sha256=args.expected_attestation_sha256,**options)
                    print(json.dumps(result,sort_keys=True));return 0
                result = check_retained_review(args.database, export, packet, response, attestation, retained,
                    expected_report_sha256=args.expected_report_sha256,
                    expected_attestation_sha256=args.expected_attestation_sha256, **options)
                print(json.dumps(result, sort_keys=True)); return 0
            if args.command == 'sign':
                value = sign_response(args.database, export, packet, response, **options, key_id=args.key_id,
                    seed=_file(args.seed_file, 32, private=True), issued_at=args.issued_at, expires_at=args.expires_at)
                status, limit = 'task_response_attestation_created', MAX_ATTESTATION_BYTES
            else:
                value = verify_response(args.database, export, packet, response, attestation, **options,
                    expected_attestation_sha256=args.expected_attestation_sha256)
                status, limit = 'enrolled_task_response_review_created', 64*1024
            raw = review._render(value)
            if len(raw) > limit: raise ValueError('task authority output exceeds bound')
            _publish(args.output, raw.decode('ascii'))
            result = dict(status=status, output_sha256=digest(raw),
                reviewer_identity_verified=False, team_consent_verified=False,
                accepted_ownership=False, remediation_performed=False)
            if args.command in ('verify', 'check', 'record'): result['enrolled_team_key_verified'] = True
    except (OSError, ValueError, TypeError, KeyError, sqlite3.DatabaseError, UnicodeError, RecursionError, OverflowError):
        print('error: task authority did not verify; check private evidence, policy, key, clock and selections', file=sys.stderr)
        return 2
    print(json.dumps(result, sort_keys=True)); return 0


if __name__ == '__main__': raise SystemExit(main())
