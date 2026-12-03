"""Authenticate a selected EC2 task issuer separately from its collector claim."""

import argparse
import base64
import hashlib
import json
from pathlib import Path
import sys

from database.ec2_assessment import _canonical
from database.ec2_history_approval import _crypto, _decode, _file, _identifier, _json
from engine.discovery import ec2_collector_attestation as capture
from engine.discovery import ec2_task_capture as task_capture
from engine.discovery.ec2_network_expectations import _pin
from engine.discovery.osquery_collector import _publish, _read

PURPOSE = 'zero-shadow-ec2-task-issuance-v1'
DOMAIN = PURPOSE.encode('ascii') + b'\0'
FIELDS = {'schema_version', 'purpose', 'key_id', 'request_sha256', 'signature_b64'}


def _pinned(data, pin, limit):
    if type(data) is not bytes or not 0 < len(data) <= limit:
        raise ValueError('bounded selected input required')
    _pin(data, pin)


def _message(envelope):
    return DOMAIN + _canonical({k: v for k, v in envelope.items() if k != 'signature_b64'}).encode('ascii')


def _task(request, policy, *, expected_request_sha256, expected_policy_sha256,
          expected_task_id, key_id, scope, account, region, audience, at, signing=False):
    if scope not in ('synthetic', 'owned', 'authorized'):
        raise ValueError('explicit supported scope required')
    task = task_capture._request(request, expected_request_sha256, scope=scope, account=account,
                                region=region, audience=audience, at=at)
    if task['task_id'] != _identifier(expected_task_id):
        raise ValueError('task identity differs from operator selection')
    key, maximum = capture._authority(policy, expected_policy_sha256, scope=scope, account=account,
        region=region, audience=audience, key_id=key_id, at=at, signing=signing, purpose=PURPOSE)
    capture._window(dict(captured_at=task['issued_at'], expires_at=task['expires_at']), key, maximum, at)
    return task, key


def issue_task(request, policy, *, key_id, seed, **selection):
    _pinned(request, selection['expected_request_sha256'], 4096)
    _pinned(policy, selection['expected_policy_sha256'], 64*1024)
    _, key = _task(request, policy, key_id=key_id, signing=True, **selection)
    SigningKey, _ = _crypto()
    if type(seed) is not bytes or len(seed) != 32:
        raise ValueError('private Ed25519 seed required')
    signer = SigningKey(seed)
    if signer.verify_key.encode() != _decode(key['public_key_b64'], 32):
        raise ValueError('issuer seed differs from enrolled key')
    envelope = dict(schema_version=1, purpose=PURPOSE, key_id=_identifier(key_id),
                    request_sha256=selection['expected_request_sha256'], signature_b64='')
    envelope['signature_b64'] = base64.b64encode(signer.sign(_message(envelope)).signature).decode('ascii')
    return envelope


def verify_task(request, issuance, policy, *, expected_issuance_sha256, **selection):
    # Independent pins precede task, envelope and authority parsing.
    for data, pin, limit in ((request, selection['expected_request_sha256'], 4096),
                            (issuance, expected_issuance_sha256, 4096),
                            (policy, selection['expected_policy_sha256'], 64*1024)):
        _pinned(data, pin, limit)
    envelope = _json(issuance, 4096)
    if (set(envelope) != FIELDS or type(envelope['schema_version']) is not int or
            envelope['schema_version'] != 1 or envelope['purpose'] != PURPOSE or
            envelope['request_sha256'] != selection['expected_request_sha256']):
        raise ValueError('issuance does not bind the selected task')
    task, key = _task(request, policy, key_id=envelope['key_id'], **selection)
    _, VerifyKey = _crypto()
    from nacl.exceptions import BadSignatureError
    try:
        VerifyKey(_decode(key['public_key_b64'], 32)).verify(_message(envelope), _decode(envelope['signature_b64'], 64))
    except BadSignatureError:
        raise ValueError('task issuer signature did not verify') from None
    return dict(task_id=task['task_id'], issuer_key_id=envelope['key_id'],
                task_signature_verified=True, one_time_use_enforced=False)


def verify_issued_capture(export, roster, request, issuance, issuer_policy, claim, collector_policy, *,
                          expected_request_sha256, expected_issuance_sha256, expected_issuer_policy_sha256,
                          expected_claim_sha256, expected_collector_policy_sha256, expected_task_id,
                          scope, account, region, audience, at):
    # Authenticate all selected outer files before entering either signature/parser path.
    for data, pin, limit in ((request, expected_request_sha256, 4096),
            (issuance, expected_issuance_sha256, 4096), (issuer_policy, expected_issuer_policy_sha256, 64*1024),
            (claim, expected_claim_sha256, 4096), (collector_policy, expected_collector_policy_sha256, 64*1024)):
        _pinned(data, pin, limit)
    context = dict(scope=scope, account=account, region=region, audience=audience, at=at)
    issued = verify_task(request, issuance, issuer_policy, expected_request_sha256=expected_request_sha256,
        expected_issuance_sha256=expected_issuance_sha256, expected_policy_sha256=expected_issuer_policy_sha256,
        expected_task_id=expected_task_id, **context)
    reviewed = task_capture.verify_claim(export, roster, request, claim, collector_policy,
        expected_request_sha256=expected_request_sha256, expected_claim_sha256=expected_claim_sha256,
        expected_policy_sha256=expected_collector_policy_sha256, **context)
    return dict(schema_version=1, report_type='issued-task-ec2-capture', task_issuance=issued,
        issuance_sha256=expected_issuance_sha256, issuer_policy_sha256=expected_issuer_policy_sha256,
        capture_review=reviewed, aws_source_verified=False, one_time_use_enforced=False,
        interpretation='Separately enrolled issuer and collector purposes authenticate the selected '
            'task and saved capture claims. Policy ownership, latest policy distribution and operator '
            'selection remain external trust inputs. No AWS origin, honest collection, measured time, '
            'replay consumption, complete collection or remediation is established.')


def _fixture_inputs():
    SigningKey, _ = _crypto()
    issuer, collector = SigningKey.generate(), SigningKey.generate()
    root = Path(__file__).resolve().parents[2]
    export = (root/'examples/ec2-interface-addresses.json').read_bytes()
    roster = (root/'examples/ec2-network-expectations.json').read_bytes()
    digest = lambda raw: hashlib.sha256(raw).hexdigest()
    encoded = lambda value: _canonical(value).encode('ascii')
    def policy(signer, purpose, key_id):
        return encoded(dict(schema_version=1, scope='synthetic', account='111122223333', region='us-east-1',
            authority=dict(schema_version=1, purpose=purpose, audience='fixture-review', max_validity_seconds=900,
                keys=[dict(key_id=key_id, public_key_b64=base64.b64encode(signer.verify_key.encode()).decode(),
                    state='active', not_before='2026-11-22T00:00:00Z', not_after='2026-11-23T00:00:00Z')])))
    issuer_policy = policy(issuer, PURPOSE, 'fixture-issuer')
    collector_policy = policy(collector, task_capture.PURPOSE, 'fixture-collector')
    task = dict(schema_version=1, task_id='fixture-task-one', scope='synthetic', account='111122223333',
        region='us-east-1', audience='fixture-review', issued_at='2026-11-22T12:00:00Z',
        expires_at='2026-11-22T12:10:00Z', expectations_sha256=digest(roster))
    request = encoded(task)
    context = dict(scope='synthetic', account='111122223333', region='us-east-1', audience='fixture-review',
                   at='2026-11-22T12:01:00Z')
    issuance = encoded(issue_task(request, issuer_policy, key_id='fixture-issuer', seed=issuer.encode(),
        expected_request_sha256=digest(request), expected_policy_sha256=digest(issuer_policy),
        expected_task_id=task['task_id'], **context))
    def claim(selected):
        return encoded(task_capture.create_claim(export, roster, selected, collector_policy,
            expected_request_sha256=digest(selected), expected_policy_sha256=digest(collector_policy),
            key_id='fixture-collector', seed=collector.encode(), captured_at='2026-11-22T12:00:30Z',
            expires_at='2026-11-22T12:09:00Z', **context))
    def selected(selected_request, task_id):
        selected_claim = claim(selected_request)
        return dict(export=export, roster=roster, request=selected_request, issuance=issuance,
            issuer_policy=issuer_policy, claim=selected_claim, collector_policy=collector_policy,
            expected_request_sha256=digest(selected_request), expected_issuance_sha256=digest(issuance),
            expected_issuer_policy_sha256=digest(issuer_policy), expected_claim_sha256=digest(selected_claim),
            expected_collector_policy_sha256=digest(collector_policy), expected_task_id=task_id, **context)
    changed = encoded(task | {'task_id':'fixture-task-two'})
    return selected(request, task['task_id']), selected(changed, 'fixture-task-two')


def exercise():
    inputs, changed = _fixture_inputs()
    result = verify_issued_capture(**inputs)
    try:
        verify_issued_capture(**changed)
    except ValueError:
        pass
    else:
        raise ValueError('collector substituted an unissued task')
    return dict(status='issued_task_capture_exercise_passed', task_signature_verified=True,
        collector_signature_verified=result['capture_review']['collector_signature_verified'],
        collector_substituted_task_rejected=True, selected_roster_matches=result['capture_review']['network_review']['selected_roster_matches'],
        one_time_use_enforced=False, aws_source_verified=False)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    commands = parser.add_subparsers(dest='command', required=True)
    commands.add_parser('demo', allow_abbrev=False)
    issue = commands.add_parser('issue', allow_abbrev=False)
    issue.add_argument('request', type=Path); issue.add_argument('issuer_policy', type=Path)
    issue.add_argument('--key-id', required=True); issue.add_argument('--seed-file', required=True, type=Path)
    verify = commands.add_parser('verify', allow_abbrev=False)
    for name in ('export', 'roster', 'request', 'issuance', 'issuer_policy', 'claim', 'collector_policy'):
        verify.add_argument(name, type=Path)
    for name in ('issuance', 'claim', 'collector-policy'):
        verify.add_argument('--expected-'+name+'-sha256', required=True)
    for command in (issue, verify):
        command.add_argument('--expected-request-sha256', required=True)
        command.add_argument('--expected-issuer-policy-sha256', required=True)
        command.add_argument('--expected-task-id', required=True)
        command.add_argument('--scope', required=True, choices=('synthetic', 'owned', 'authorized'))
        for name in ('account', 'region', 'audience', 'at'):
            command.add_argument('--'+name, required=True)
        command.add_argument('--output', required=True, type=Path)
    args = vars(parser.parse_args(argv)); command = args.pop('command'); output = args.pop('output', None)
    try:
        if command == 'demo':
            print(json.dumps(exercise(), sort_keys=True))
            return 0
        for name in ('export', 'roster', 'request', 'issuance', 'issuer_policy', 'claim', 'collector_policy'):
            if name in args:
                args[name] = _read(args[name])
        if command == 'issue':
            policy = args.pop('issuer_policy')
            args['expected_policy_sha256'] = args.pop('expected_issuer_policy_sha256')
            seed = _file(args.pop('seed_file'), 32, private=True)
            report = issue_task(args.pop('request'), policy, seed=seed, **args)
            status = 'ec2_task_issued'
        else:
            report = verify_issued_capture(**args); status = 'issued_task_capture_review_created'
        rendered = capture._render(report); _publish(output, rendered)
    except (OSError, ValueError, TypeError, KeyError, UnicodeError, RecursionError, OverflowError):
        print('error: task issuance failed; check private files, independent policies/pins, task selection and clock', file=sys.stderr)
        return 2
    print(json.dumps(dict(status=status, output_sha256=hashlib.sha256(rendered.encode()).hexdigest(),
                          one_time_use_enforced=False, aws_source_verified=False), sort_keys=True))
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
