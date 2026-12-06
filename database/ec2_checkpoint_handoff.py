"""Authenticate enrolled recovery checkpoints and retain a recipient-local head."""

import argparse
import base64
import hashlib
import json
import os
from pathlib import Path
import sqlite3
import sys
import tempfile

from database import ec2_enrolled_journal as enrolled
from database import ec2_enrolled_recovery as recovery
from database import ec2_history_approval as signatures
from database import ec2_recipient_checkpoint as heads
from database import ec2_task_acceptance as tasks
from database.ec2_review_history import _check_digest

PURPOSE = 'zero-shadow-enrolled-checkpoint-handoff-v1'
DOMAIN = PURPOSE.encode('ascii') + b'\x00'
ZERO = '0' * 64
FIELDS = {'schema_version','purpose','sequence','predecessor_sha256','checkpoint_sha256',
          'enrollment_sha256','journal_id','audience','policy_sha256','key_id',
          'issued_at','expires_at','signature_b64'}


def _sha(raw):
    return hashlib.sha256(raw).hexdigest()


def _message(value):
    return DOMAIN + enrolled._encode({k:v for k,v in value.items() if k != 'signature_b64'})


def _shape(value):
    if (set(value) != FIELDS or type(value['schema_version']) is not int or value['schema_version'] != 1 or
            value['purpose'] != PURPOSE or type(value['sequence']) is not int or not 1 <= value['sequence'] <= 1000000 or
            type(value['journal_id']) is not str or len(value['journal_id']) != 32 or
            any(c not in '0123456789abcdef' for c in value['journal_id'])):
        raise ValueError('unsupported checkpoint handoff')
    for key in ('predecessor_sha256','checkpoint_sha256','enrollment_sha256','policy_sha256'):
        _check_digest(value[key])
    if (value['sequence'] == 1) != (value['predecessor_sha256'] == ZERO):
        raise ValueError('initial or successor handoff predecessor differs')
    signatures._identifier(value['audience']); signatures._identifier(value['key_id'])
    signatures._time(value['issued_at']); signatures._time(value['expires_at'])
    signatures._decode(value['signature_b64'],64)


def _verify(raw, enrollment, policy, *, expected_handoff_sha256, expected_enrollment_sha256,
            expected_policy_sha256, audience, at):
    _check_digest(expected_handoff_sha256)
    if type(raw) is not bytes or not 0 < len(raw) <= 4096 or _sha(raw) != expected_handoff_sha256:
        raise ValueError('independently selected handoff bytes required')
    selected = enrolled._selected(enrollment,expected_enrollment_sha256)
    value = signatures._json(raw,4096); _shape(value)
    if raw != enrolled._encode(value) or any(value[k] != v for k,v in dict(
            enrollment_sha256=expected_enrollment_sha256,journal_id=selected['journal_id'],
            audience=audience,policy_sha256=expected_policy_sha256).items()) or selected['audience'] != audience:
        raise ValueError('handoff differs from selected enrollment, policy or recipient')
    key, maximum = signatures._policy(policy,expected_policy_sha256,audience,value['key_id'],at,
                                      signing=True,purpose=PURPOSE)
    issued,expires,now = (signatures._time(value['issued_at']),
                         signatures._time(value['expires_at']),signatures._time(at))
    if (not issued <= now < expires or not 0 < (expires-issued).total_seconds() <= maximum or
            issued < signatures._time(key['not_before']) or expires > signatures._time(key['not_after'])):
        raise ValueError('handoff is outside selected validity bounds')
    _, VerifyKey = signatures._crypto()
    from nacl.exceptions import BadSignatureError
    try: VerifyKey(signatures._decode(key['public_key_b64'],32)).verify(_message(value),
                signatures._decode(value['signature_b64'],64))
    except BadSignatureError: raise ValueError('checkpoint handoff signature differs') from None
    return value, selected


def _checkpoint(database, raw, selected, enrollment_pin, checkpoint_pin):
    if type(raw) is not bytes or not 0 < len(raw) <= 4096 or _sha(raw) != checkpoint_pin:
        raise ValueError('checkpoint bytes differ from signed selection')
    document = recovery._document(recovery.recovery._closed(database),selected,enrollment_pin)
    if raw != enrolled._encode(document): raise ValueError('complete checkpoint state did not reproduce')
    return document


def sign(database, enrollment, checkpoint, policy, *, expected_enrollment_sha256,
         expected_checkpoint_sha256, expected_policy_sha256, audience, key_id, seed,
         sequence, predecessor_sha256, issued_at, expires_at, at):
    selected = enrolled._selected(enrollment,expected_enrollment_sha256)
    _check_digest(expected_checkpoint_sha256)
    _checkpoint(database,checkpoint,selected,expected_enrollment_sha256,expected_checkpoint_sha256)
    key,_ = signatures._policy(policy,expected_policy_sha256,audience,key_id,at,signing=True,purpose=PURPOSE)
    SigningKey,_ = signatures._crypto()
    if type(seed) is not bytes or len(seed) != 32: raise ValueError('private 32-byte seed required')
    signer = SigningKey(seed)
    if signer.verify_key.encode() != signatures._decode(key['public_key_b64'],32):
        raise ValueError('signer differs from enrolled checkpoint publisher')
    value = dict(schema_version=1,purpose=PURPOSE,sequence=sequence,predecessor_sha256=predecessor_sha256,
        checkpoint_sha256=expected_checkpoint_sha256,enrollment_sha256=expected_enrollment_sha256,
        journal_id=selected['journal_id'],audience=audience,policy_sha256=expected_policy_sha256,
        key_id=key_id,issued_at=issued_at,expires_at=expires_at)
    value['signature_b64'] = base64.b64encode(signer.sign(_message(value)).signature).decode('ascii')
    raw = enrolled._encode(value)
    _verify(raw,enrollment,policy,expected_handoff_sha256=_sha(raw),
        expected_enrollment_sha256=expected_enrollment_sha256,expected_policy_sha256=expected_policy_sha256,
        audience=audience,at=at)
    return raw


def _read_head(path, pin, enrollment_pin, selected):
    _check_digest(pin)
    raw = signatures._file(path,8192,private=True)
    if _sha(raw) != pin: raise ValueError('retained recipient head pin differs')
    value = signatures._json(raw,8192)
    if (set(value) != {'schema_version','report_type','handoff','checkpoint'} or
            type(value['schema_version']) is not int or value['schema_version'] != 1 or
            value['report_type'] != 'accepted-enrolled-checkpoint-handoff' or
            raw != enrolled._encode(value)):
        raise ValueError('unsupported retained recipient head')
    _shape(value['handoff']); claim = value['handoff']
    if (claim['enrollment_sha256'] != enrollment_pin or claim['journal_id'] != selected['journal_id'] or
            claim['audience'] != selected['audience'] or
            claim['checkpoint_sha256'] != _sha(enrolled._encode(value['checkpoint']))):
        raise ValueError('retained head context differs')
    return raw,value


def accept(head, database, enrollment, checkpoint, handoff, policy, *, bootstrap=False,
           expected_accepted_sha256=None, **options):
    if os.name != 'posix' or type(bootstrap) is not bool or bootstrap == (expected_accepted_sha256 is not None):
        raise ValueError('choose new POSIX bootstrap or an independently pinned predecessor')
    claim,selected = _verify(handoff,enrollment,policy,**options)
    document = _checkpoint(database,checkpoint,selected,options['expected_enrollment_sha256'],claim['checkpoint_sha256'])
    raw = enrolled._encode(dict(schema_version=1,report_type='accepted-enrolled-checkpoint-handoff',
                               handoff=claim,checkpoint=document))
    head = Path(head); recovery.recovery._private_directory(head.parent)
    with heads._writer_lock(head):
        if bootstrap:
            if os.path.lexists(head) or claim['sequence'] != 1: raise ValueError('new initial recipient head required')
        else:
            old,previous = _read_head(head,expected_accepted_sha256,options['expected_enrollment_sha256'],selected)
            if old == raw:
                return dict(status='checkpoint_handoff_accepted',accepted_sha256=_sha(raw),
                            sequence=claim['sequence'],inserted=False,global_freshness_verified=False)
            if (claim['sequence'] != previous['handoff']['sequence']+1 or
                    claim['predecessor_sha256'] != expected_accepted_sha256):
                raise ValueError('handoff sequence or exact predecessor differs')
        heads._commit(head,raw,bootstrap)
    return dict(status='checkpoint_handoff_accepted',accepted_sha256=_sha(raw),
                sequence=claim['sequence'],inserted=True,global_freshness_verified=False)


def restore(head, source, output, enrollment, *, expected_accepted_sha256, expected_enrollment_sha256):
    selected = enrolled._selected(enrollment,expected_enrollment_sha256)
    head = Path(head); recovery.recovery._private_directory(head.parent)
    with heads._writer_lock(head):
        _,value = _read_head(head,expected_accepted_sha256,expected_enrollment_sha256,selected)
        result = recovery.copy_store(source,output,enrollment,enrolled._encode(value['checkpoint']),
            expected_enrollment_sha256=expected_enrollment_sha256,
            expected_checkpoint_sha256=value['handoff']['checkpoint_sha256'],restoring=True)
    return dict(result,status='accepted_checkpoint_journal_restored',accepted_head_selected=True,
                global_freshness_verified=False)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__,allow_abbrev=False)
    commands = parser.add_subparsers(dest='command',required=True)
    commands.add_parser('demo',allow_abbrev=False)
    for name in ('sign','accept','restore'):
        sub = commands.add_parser(name,allow_abbrev=False)
        sub.add_argument('database',type=Path);sub.add_argument('enrollment',type=Path)
        sub.add_argument('--expected-enrollment-sha256',required=True)
        sub.add_argument('--output',type=Path,required=True)
        if name == 'restore':
            sub.add_argument('--head',type=Path,required=True);sub.add_argument('--expected-accepted-sha256',required=True)
            continue
        for field in ('checkpoint','policy'): sub.add_argument('--'+field,type=Path,required=True)
        for field in ('policy','checkpoint'):
            if field == 'policy' or name == 'sign':sub.add_argument('--expected-'+field+'-sha256',required=True)
        for field in ('audience','at'):sub.add_argument('--'+field,required=True)
        if name == 'sign':
            sub.add_argument('--seed-file',type=Path,required=True);sub.add_argument('--sequence',type=int,required=True)
            for field in ('predecessor-sha256','key-id','issued-at','expires-at'):sub.add_argument('--'+field,required=True)
        else:
            sub.add_argument('--handoff',type=Path,required=True);sub.add_argument('--expected-handoff-sha256',required=True)
            mode=sub.add_mutually_exclusive_group(required=True)
            mode.add_argument('--bootstrap',action='store_true');mode.add_argument('--expected-accepted-sha256')
    args=vars(parser.parse_args(argv));command=args.pop('command')
    try:
        if command == 'demo': result=exercise()
        else:
            args['enrollment']=recovery.recovery._closed_checkpoint_file(args['enrollment'])
            if command == 'restore':
                result=restore(args.pop('head'),args.pop('database'),args.pop('output'),**args)
            else:
                for field in ('checkpoint','policy'):args[field]=signatures._file(args[field],4096 if field=='checkpoint' else 65536)
                if command == 'sign':
                    args['seed']=signatures._file(args.pop('seed_file'),32,private=True)
                    output=args.pop('output');raw=sign(**args)
                    recovery.recovery._private_directory(output.parent);recovery.recovery._publish(output,raw)
                    result=dict(status='checkpoint_handoff_signed',handoff_sha256=_sha(raw))
                else:
                    args['handoff']=signatures._file(args['handoff'],4096)
                    result=accept(args.pop('output'),**args)
    except (OSError,ValueError,TypeError,KeyError,sqlite3.DatabaseError,UnicodeError,RecursionError,OverflowError):
        print('error: checkpoint handoff did not confirm success; preserve private state and selected pins',file=sys.stderr)
        return 2
    print(json.dumps(result,sort_keys=True));return 0


def _fixture(root):
    from datetime import timedelta
    inputs,_ = tasks._fixture_inputs()
    database=root/'journal.sqlite';mirror=root/'mirror.sqlite'
    enrolled.initialize(database);tasks.initialize(mirror)
    enrollment_path=root/'enrollment.json'
    enrolled.enroll(database,enrollment_path,**{k:inputs[k] for k in ('scope','account','region','audience')})
    enrollment=enrollment_path.read_bytes();SigningKey,_=signatures._crypto();signer=SigningKey.generate()
    at=inputs['at'];now=signatures._time(at)
    stamp=lambda delta:(now+timedelta(seconds=delta)).strftime('%Y-%m-%dT%H:%M:%SZ')
    policy=enrolled._encode(dict(schema_version=1,purpose=PURPOSE,audience=inputs['audience'],
        max_validity_seconds=3600,keys=[dict(key_id='checkpoint-publisher',
            public_key_b64=base64.b64encode(signer.verify_key.encode()).decode(),state='active',
            not_before=stamp(-3600),not_after=stamp(3600))]))
    shared=dict(expected_enrollment_sha256=_sha(enrollment),expected_policy_sha256=_sha(policy),
                audience=inputs['audience'],at=at)
    signing=dict(key_id='checkpoint-publisher',seed=signer.encode(),issued_at=stamp(-60),expires_at=stamp(600))
    return database,mirror,inputs,enrollment,policy,shared,signing


def exercise():
    with tempfile.TemporaryDirectory(prefix='checkpoint-handoff-') as directory:
        root=Path(directory)
        database,mirror,inputs,enrollment,policy,shared,signing=_fixture(root)
        def offered(name,sequence,predecessor):
            path=root/name
            result=recovery.checkpoint(database,path,enrollment,
                expected_enrollment_sha256=shared['expected_enrollment_sha256'])
            checkpoint=path.read_bytes()
            raw=sign(database,enrollment,checkpoint,policy,expected_checkpoint_sha256=result['checkpoint_sha256'],
                sequence=sequence,predecessor_sha256=predecessor,**shared,**signing)
            return checkpoint,raw
        old_checkpoint,old_handoff=offered('old.json',1,ZERO)
        old=root/'old.sqlite';old.write_bytes(database.read_bytes());old.chmod(0o600)
        head=root/'accepted.json'
        first=accept(head,database,enrollment,old_checkpoint,old_handoff,policy,
            bootstrap=True,expected_handoff_sha256=_sha(old_handoff),**shared)
        enrolled.accept(database,mirror,enrollment,expected_enrollment_sha256=shared['expected_enrollment_sha256'],**inputs)
        checkpoint,handoff=offered('current.json',2,first['accepted_sha256'])
        current=accept(head,database,enrollment,checkpoint,handoff,policy,
            expected_accepted_sha256=first['accepted_sha256'],expected_handoff_sha256=_sha(handoff),**shared)
        try:accept(head,old,enrollment,old_checkpoint,old_handoff,policy,
            expected_accepted_sha256=current['accepted_sha256'],expected_handoff_sha256=_sha(old_handoff),**shared)
        except ValueError:pass
        else:raise ValueError('old signed handoff replaced accepted successor')
        options=dict(expected_accepted_sha256=current['accepted_sha256'],
                     expected_enrollment_sha256=shared['expected_enrollment_sha256'])
        try:restore(head,old,root/'stale.sqlite',enrollment,**options)
        except ValueError:pass
        else:raise ValueError('old database restored under accepted newer head')
        restored=root/'restored.sqlite';restore(head,database,restored,enrollment,**options)
        if restored.read_bytes()!=database.read_bytes():raise ValueError('restored bytes differ')
        try:enrolled.accept(restored,mirror,enrollment,expected_enrollment_sha256=shared['expected_enrollment_sha256'],**inputs)
        except tasks.TaskAlreadyAccepted:pass
        else:raise ValueError('restored journal reaccepted consumed task')
    return dict(status='checkpoint_handoff_exercise_passed',accepted_sequence=2,
        old_signed_handoff_rejected=True,stale_backup_rejected=True,exact_bytes_restored=True,
        duplicate_task_rejected=True,global_freshness_verified=False,global_writer_fencing=False,
        artifacts_retained=False,temporary_keys_only=True)


if __name__ == '__main__': raise SystemExit(main())
