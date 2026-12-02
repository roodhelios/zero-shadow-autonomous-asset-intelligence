"""Bind saved EC2 collector claims to an independently selected recipient task and window."""

import argparse
import base64
import hashlib
import json
from pathlib import Path
import sys

from database.ec2_assessment import _canonical
from database.ec2_history_approval import _crypto, _decode, _identifier, _json, _time
from engine.discovery import ec2_collector_attestation as capture
from engine.discovery.ec2_network_expectations import _pin, MAX_EXPECTATIONS_BYTES
from engine.discovery.osquery_collector import _publish, _read, MAX_INPUT_BYTES

PURPOSE = 'zero-shadow-ec2-task-capture-v1'
DOMAIN = PURPOSE.encode('ascii') + b'\x00'
REQUEST_FIELDS = {'schema_version', 'task_id', 'scope', 'account', 'region', 'audience',
                  'issued_at', 'expires_at', 'expectations_sha256'}
FIELDS = capture.FIELDS | {'request_sha256'}


def _request(data, expected, *, scope, account, region, audience, at):
    if type(data) is not bytes or not 0 < len(data) <= 4096:
        raise ValueError('bounded task required')
    _pin(data, expected)
    task = _json(data, 4096)
    if (set(task) != REQUEST_FIELDS or type(task['schema_version']) is not int or task['schema_version'] != 1 or
            any(task[name] != value for name, value in
                dict(scope=scope, account=account, region=region, audience=audience).items())):
        raise ValueError('selected task context differs')
    _identifier(task['task_id']); _identifier(task['audience'])
    digest = task['expectations_sha256']
    if type(digest) is not str or len(digest) != 64 or any(c not in '0123456789abcdef' for c in digest):
        raise ValueError('task must select exact roster bytes')
    issued, expires, now = _time(task['issued_at']), _time(task['expires_at']), _time(at)
    if not issued <= now < expires or not 0 < (expires-issued).total_seconds() <= 900:
        raise ValueError('task is future, expired or exceeds fifteen minutes')
    return task


def _task_window(task, claim):
    if not (_time(task['issued_at']) <= _time(claim['captured_at']) < _time(claim['expires_at'])
            <= _time(task['expires_at'])):
        raise ValueError('capture interval must fit selected task')
    if claim['expectations_sha256'] != task['expectations_sha256']:
        raise ValueError('collector roster differs from task')


def _message(claim):
    return DOMAIN + _canonical({k: v for k, v in claim.items() if k != 'signature_b64'}).encode('ascii')


def create_claim(export, roster, request, policy, *, expected_request_sha256, expected_policy_sha256,
                 scope, account, region, audience, key_id, seed, captured_at, expires_at, at):
    task = _request(request, expected_request_sha256, scope=scope, account=account, region=region, audience=audience, at=at)
    key, maximum = capture._authority(policy, expected_policy_sha256, scope=scope, account=account,
        region=region, audience=audience, key_id=key_id, at=at, signing=True, purpose=PURPOSE)
    SigningKey, _ = _crypto()
    if type(seed) is not bytes or len(seed) != 32: raise ValueError('private Ed25519 seed required')
    signer = SigningKey(seed)
    if signer.verify_key.encode() != _decode(key['public_key_b64'], 32): raise ValueError('signer is not enrolled')
    _pin(roster, task['expectations_sha256'])
    report = capture._review(export, roster, scope=scope, account=account, region=region)
    claim = dict(schema_version=1, purpose=PURPOSE, scope=scope, account=account, region=region,
        audience=audience, key_id=_identifier(key_id), export_sha256=report['original_sha256'],
        expectations_sha256=task['expectations_sha256'], request_sha256=expected_request_sha256,
        captured_at=captured_at, expires_at=expires_at, signature_b64='')
    capture._window(claim, key, maximum, at); _task_window(task, claim)
    claim['signature_b64'] = base64.b64encode(signer.sign(_message(claim)).signature).decode('ascii')
    return claim


def verify_claim(export, roster, request, claim_data, policy, *, expected_request_sha256,
                 expected_claim_sha256, expected_policy_sha256, scope, account, region, audience, at):
    # All independently selected outer pins precede task, policy or claim parsing.
    for data, pin, limit in ((request, expected_request_sha256, 4096), (claim_data, expected_claim_sha256, 4096),
                             (policy, expected_policy_sha256, 64*1024)):
        if type(data) is not bytes or not 0 < len(data) <= limit: raise ValueError('bounded selected bytes required')
        _pin(data, pin)
    task = _request(request, expected_request_sha256, scope=scope, account=account, region=region, audience=audience, at=at)
    claim = _json(claim_data, 4096)
    if (set(claim) != FIELDS or type(claim['schema_version']) is not int or claim['schema_version'] != 1 or
            claim['purpose'] != PURPOSE or claim['request_sha256'] != expected_request_sha256 or
            any(claim[name] != value for name, value in dict(scope=scope,account=account,region=region,audience=audience).items())):
        raise ValueError('claim does not bind selected task')
    key, maximum = capture._authority(policy, expected_policy_sha256, scope=scope, account=account,
        region=region, audience=audience, key_id=claim['key_id'], at=at, purpose=PURPOSE)
    capture._window(claim, key, maximum, at); _task_window(task, claim)
    _, VerifyKey = _crypto()
    from nacl.exceptions import BadSignatureError
    try: VerifyKey(_decode(key['public_key_b64'], 32)).verify(_message(claim), _decode(claim['signature_b64'], 64))
    except BadSignatureError: raise ValueError('task capture signature did not verify') from None
    _pin(export, claim['export_sha256']); _pin(roster, claim['expectations_sha256'])
    report = capture._review(export, roster, scope=scope, account=account, region=region)
    return dict(schema_version=1, report_type='task-bound-ec2-capture', request_sha256=expected_request_sha256,
        claim_sha256=expected_claim_sha256, policy_sha256=expected_policy_sha256, task_id=task['task_id'],
        verified_at=at, captured_at_claim=claim['captured_at'], collector_signature_verified=True,
        selected_task_bound=True, one_time_use_enforced=False, capture_time_is_claim=True,
        aws_source_verified=False, collection_completeness_established=False, network_review=report,
        interpretation='Enrolled task-capture key signed exact export, selected roster and selected task bytes. '
            'Task/policy pins require trusted independent selection. Time is claimed, not measured collection. '
            'No AWS origin proof, honest collector, latest policy/roster distribution, replay store, '
            'one-time use, live capture, complete collection, effective exposure or remediation is established.')


def exercise():
    SigningKey, _ = _crypto(); signer = SigningKey.generate()
    root = Path(__file__).resolve().parents[2]
    export = (root/'examples/ec2-interface-addresses.json').read_bytes()
    roster = (root/'examples/ec2-network-expectations.json').read_bytes()
    policy = _canonical(dict(schema_version=1, scope='synthetic', account='111122223333', region='us-east-1',
        authority=dict(schema_version=1, purpose=PURPOSE, audience='fixture-review', max_validity_seconds=900, keys=[
            dict(key_id='fixture-collector', public_key_b64=base64.b64encode(signer.verify_key.encode()).decode(),
                 state='active', not_before='2026-11-22T00:00:00Z', not_after='2026-11-23T00:00:00Z')]))).encode()
    request = _canonical(dict(schema_version=1, task_id='fixture-task-one', scope='synthetic', account='111122223333',
        region='us-east-1', audience='fixture-review', issued_at='2026-11-22T12:00:00Z',
        expires_at='2026-11-22T12:10:00Z', expectations_sha256=hashlib.sha256(roster).hexdigest())).encode()
    settings = dict(expected_request_sha256=hashlib.sha256(request).hexdigest(), expected_policy_sha256=hashlib.sha256(policy).hexdigest(),
                    scope='synthetic', account='111122223333', region='us-east-1', audience='fixture-review', at='2026-11-22T12:01:00Z')
    claim = _canonical(create_claim(export,roster,request,policy,**settings,key_id='fixture-collector',seed=signer.encode(),
        captured_at='2026-11-22T12:00:30Z',expires_at='2026-11-22T12:09:00Z')).encode()
    report = verify_claim(export,roster,request,claim,policy,expected_claim_sha256=hashlib.sha256(claim).hexdigest(),**settings)
    changed = _json(request,4096); changed['task_id']='fixture-task-two'; changed=_canonical(changed).encode()
    try: verify_claim(export,roster,changed,claim,policy,expected_claim_sha256=hashlib.sha256(claim).hexdigest(),
                      **dict(settings,expected_request_sha256=hashlib.sha256(changed).hexdigest()))
    except ValueError: pass
    else: raise ValueError('different task accepted')
    return dict(status='task_bound_capture_exercise_passed', selected_task_bound=report['selected_task_bound'],
        different_task_rejected=True, collector_signature_verified=True, one_time_use_enforced=False,
        aws_source_verified=False, selected_roster_matches=report['network_review']['selected_roster_matches'])


def main(argv=None):
    parser=argparse.ArgumentParser(description=__doc__,allow_abbrev=False)
    commands=parser.add_subparsers(dest='command',required=True);commands.add_parser('demo')
    selected=commands.add_parser('verify',allow_abbrev=False)
    for name in ('export','roster','request','claim_data','policy'):selected.add_argument(name,type=Path)
    for name in ('request','claim','policy'):selected.add_argument('--expected-'+name+'-sha256',required=True)
    selected.add_argument('--scope',choices=('synthetic','owned','authorized'),required=True)
    for name in ('account','region','audience','at'):selected.add_argument('--'+name,required=True)
    selected.add_argument('--output',required=True,type=Path)
    args=vars(parser.parse_args(argv));command=args.pop('command')
    try:
        if command=='demo':result=exercise()
        else:
            output=args.pop('output')
            for name,limit in (('export',MAX_INPUT_BYTES),('roster',MAX_EXPECTATIONS_BYTES),('request',4096),('claim_data',4096),('policy',64*1024)):
                args[name]=_read(args[name])
                if len(args[name])>limit:raise ValueError('selected file exceeds bound')
            report=verify_claim(**args);rendered=capture._render(report);_publish(output,rendered)
            result=dict(status='task_bound_capture_review_created',selected_task_bound=True,collector_signature_verified=True,
                one_time_use_enforced=False,aws_source_verified=False,report_sha256=hashlib.sha256(rendered.encode()).hexdigest())
    except (OSError,ValueError,TypeError,KeyError,UnicodeError,RecursionError,OverflowError):
        print('error: task capture failed; check private originals, selected task/policy pins, recipient context and clock',file=sys.stderr)
        return 2
    print(json.dumps(result,sort_keys=True));return 0


if __name__=='__main__':raise SystemExit(main())
