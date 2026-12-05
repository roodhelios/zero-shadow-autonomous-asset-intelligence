"""Copy closed task-acceptance stores under an independently selected recovery checkpoint."""

import argparse
from contextlib import closing
import hashlib
import json
import os
from pathlib import Path
import re
import sqlite3
import stat
import sys
import tempfile

from database import ec2_task_acceptance as tasks
from database.assessment_backup import _private_directory, _publish
from database.ec2_assessment import _canonical
from engine.discovery.osquery_collector import _unique_fields

MAX_CHECKPOINT_BYTES = 4096
DOMAIN = b'zero-shadow-task-store-checkpoint-v1\x00'


def _label(value):
    if type(value) is not str or re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9_.-]{0,63}', value) is None:
        raise ValueError('explicit bounded store label required')


def _closed(database):
    database = Path(database)
    _private_directory(database.parent)
    sidecars = [Path(str(database)+suffix) for suffix in ('-journal', '-wal', '-shm')]
    if any(os.path.lexists(path) for path in sidecars):
        raise ValueError('quiesced closed task store required')
    with os.fdopen(os.open(database, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), 'rb') as source:
        before = os.fstat(source.fileno())
        if (not stat.S_ISREG(before.st_mode) or before.st_uid != os.getuid() or before.st_nlink != 1 or
                stat.S_IMODE(before.st_mode) != 0o600 or not 0 < before.st_size <= tasks.MAX_DATABASE_BYTES):
            raise ValueError('owned private bounded single-link store required')
        data = source.read(tasks.MAX_DATABASE_BYTES+1)
        after = os.fstat(source.fileno()); current = database.lstat()
        if (len(data) != before.st_size or
                any(getattr(before, field) != getattr(after, field)
                    for field in ('st_size', 'st_mtime_ns', 'st_ctime_ns')) or
                (current.st_dev, current.st_ino) != (before.st_dev, before.st_ino) or
                any(os.path.lexists(path) for path in sidecars)):
            raise ValueError('task store changed during capture')
    return data


def _inspect(data, *, validator=tasks._validate):
    """Check native schema, SQLite integrity and every stored receipt, without issuer calls."""
    state = hashlib.sha256(DOMAIN); count = 0
    with tempfile.TemporaryDirectory(prefix='task-store-check-') as temporary:
        path = Path(temporary)/'captured.sqlite'; path.write_bytes(data); path.chmod(0o600)
        with closing(sqlite3.connect(path.as_uri()+'?mode=ro', uri=True)) as connection:
            connection.execute('PRAGMA trusted_schema=OFF'); connection.execute('PRAGMA query_only=ON')
            validator(connection)
            if connection.execute('PRAGMA integrity_check').fetchall() != [('ok',)]:
                raise ValueError('task store integrity check failed')
            rows = connection.execute('SELECT scope,account,region,audience,task_id,request_sha256,'
                'accepted_at,review_sha256,review_json FROM task_acceptance '
                'ORDER BY scope,account,region,audience,task_id')
            for row in rows:
                count += 1
                if count > tasks.MAX_TASKS:
                    raise ValueError('task store row bound exceeded')
                identity = tasks._identity(dict(zip(tasks.IDENTITY, row[:5])))
                if any(type(value) is not str or re.fullmatch('[0-9a-f]{64}', value) is None
                       for value in (row[5], row[7])):
                    raise ValueError('stored receipt pins are malformed')
                receipt = tasks._receipt(identity, row[5:])
                if _canonical(receipt['review']) != row[8]:
                    raise ValueError('stored review is not native canonical JSON')
                state.update((_canonical(list(row))+'\n').encode('ascii'))
    return count, state.hexdigest()


def checkpoint(database, output, *, store_label):
    _label(store_label)
    output = Path(output); _private_directory(output.parent)
    if os.path.lexists(output):
        raise ValueError('new checkpoint path required')
    data = _closed(database); count, state = _inspect(data)
    document = dict(schema_version=1, report_type='ec2-task-store-recovery-checkpoint',
        store_label=store_label, database_sha256=hashlib.sha256(data).hexdigest(),
        database_size_bytes=len(data), acceptance_count=count, acceptance_state_sha256=state,
        stored_reviews_reverified=False, requires_quiesced_writers=True)
    encoded = (_canonical(document)+'\n').encode('ascii')
    _publish(output, encoded)
    return dict(status='ec2_task_recovery_checkpoint_created', checkpoint_sha256=hashlib.sha256(encoded).hexdigest(),
        acceptance_count=count, independent_retention_required=True, stored_reviews_reverified=False)


def _selected_checkpoint(data, expected_checkpoint_sha256, store_label):
    # The independently retained pin precedes JSON parsing and any database interpretation.
    if (type(data) is not bytes or not 0 < len(data) <= MAX_CHECKPOINT_BYTES or
            type(expected_checkpoint_sha256) is not str or
            re.fullmatch('[0-9a-f]{64}', expected_checkpoint_sha256) is None or
            hashlib.sha256(data).hexdigest() != expected_checkpoint_sha256):
        raise ValueError('independently pinned checkpoint bytes required')
    _label(store_label)
    value = json.loads(data.decode('ascii'), object_pairs_hook=_unique_fields)
    if (type(value) is not dict or set(value) != {'schema_version','report_type','store_label',
            'database_sha256','database_size_bytes','acceptance_count','acceptance_state_sha256',
            'stored_reviews_reverified','requires_quiesced_writers'} or
            type(value['schema_version']) is not int or value['schema_version'] != 1 or
            value['report_type'] != 'ec2-task-store-recovery-checkpoint' or
            value['store_label'] != store_label or value['stored_reviews_reverified'] is not False or
            value['requires_quiesced_writers'] is not True or
            type(value['acceptance_count']) is not int or not 0 <= value['acceptance_count'] <= tasks.MAX_TASKS or
            type(value['database_size_bytes']) is not int or not 0 < value['database_size_bytes'] <= tasks.MAX_DATABASE_BYTES or
            any(type(value[name]) is not str or re.fullmatch('[0-9a-f]{64}',value[name]) is None
                for name in ('database_sha256','acceptance_state_sha256'))):
        raise ValueError('unsupported selected recovery checkpoint')
    return value


def copy_store(source, destination, checkpoint_data, *, expected_checkpoint_sha256, store_label, restoring=False):
    """Require exactly the selected checkpoint state; never replace a live store."""
    if type(restoring) is not bool:
        raise ValueError('explicit copy operation required')
    selected = _selected_checkpoint(checkpoint_data, expected_checkpoint_sha256, store_label)
    destination = Path(destination); _private_directory(destination.parent)
    if os.path.lexists(destination) or any(os.path.lexists(str(destination)+suffix)
                                         for suffix in ('-journal','-wal','-shm')):
        raise ValueError('new destination path required')
    data = _closed(source)
    if len(data) != selected['database_size_bytes'] or hashlib.sha256(data).hexdigest() != selected['database_sha256']:
        raise ValueError('store bytes differ from selected recovery checkpoint')
    count, state = _inspect(data)
    if (count,state) != (selected['acceptance_count'],selected['acceptance_state_sha256']):
        raise ValueError('complete stored acceptance state differs')
    _publish(destination,data)
    return dict(status='ec2_task_store_restored' if restoring else 'ec2_task_store_backup_created',
        database_sha256=selected['database_sha256'], checkpoint_sha256=expected_checkpoint_sha256,
        acceptance_count=count, exact_bytes_published=True, stored_reviews_reverified=False,
        global_one_time_use_established=False)


def exercise():
    inputs, _ = tasks._fixture_inputs()
    selection = {name:inputs[name] for name in tasks.IDENTITY}
    with tempfile.TemporaryDirectory(prefix='task-recovery-') as temporary:
        root = Path(temporary); database = root/'tasks.sqlite'; tasks.initialize(database)
        old = root/'before.sqlite'; old.write_bytes(database.read_bytes()); old.chmod(0o600)
        tasks.accept_capture(database, **inputs)
        checked = checkpoint(database, root/'checkpoint.json', store_label='synthetic-recipient')
        checkpoint_data = (root/'checkpoint.json').read_bytes()
        settings = dict(expected_checkpoint_sha256=checked['checkpoint_sha256'],store_label='synthetic-recipient')
        copy_store(database, root/'backup.sqlite', checkpoint_data, **settings)
        original = database.read_bytes(); database.unlink()
        copy_store(root/'backup.sqlite', database, checkpoint_data, restoring=True, **settings)
        if database.read_bytes()!=original or not tasks.read_acceptance(database,**selection)['one_time_acceptance_in_this_store']:
            raise ValueError('restored acceptance receipt differs')
        try: tasks.accept_capture(database,**inputs)
        except tasks.TaskAlreadyAccepted: pass
        else: raise ValueError('restored store accepted an already consumed task')
        try: copy_store(old, root/'rolled-back.sqlite',checkpoint_data,restoring=True,**settings)
        except ValueError: pass
        else: raise ValueError('older store passed a newer independently selected checkpoint')
    return dict(status='ec2_task_recovery_exercise_passed',acceptance_count=1,
        original_store_removed=True,exact_bytes_restored=True,stored_receipt_recovered=True,
        repeated_task_rejected=True,older_store_rejected=True,stored_reviews_reverified=False,
        global_one_time_use_established=False,artifacts_retained=False)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__,allow_abbrev=False)
    commands = parser.add_subparsers(dest='command',required=True)
    commands.add_parser('demo',allow_abbrev=False)
    make = commands.add_parser('checkpoint',allow_abbrev=False)
    make.add_argument('database',type=Path);make.add_argument('--output',type=Path,required=True)
    make.add_argument('--store-label',required=True)
    for name in ('backup','restore'):
        command = commands.add_parser(name,allow_abbrev=False)
        command.add_argument('source',type=Path);command.add_argument('checkpoint_file',type=Path)
        command.add_argument('--output',type=Path,required=True);command.add_argument('--store-label',required=True)
        command.add_argument('--expected-checkpoint-sha256',required=True)
    args=vars(parser.parse_args(argv));command=args.pop('command')
    try:
        if command=='demo':result=exercise()
        elif command=='checkpoint':result=checkpoint(**args)
        else:
            data=_closed_checkpoint_file(args.pop('checkpoint_file'))
            result=copy_store(args.pop('source'),args.pop('output'),data,restoring=command=='restore',**args)
    except (OSError,ValueError,TypeError,KeyError,sqlite3.DatabaseError,UnicodeError,RecursionError,OverflowError):
        print('error: task recovery failed; keep writers stopped and inspect private store, checkpoint and pins',file=sys.stderr)
        return 2
    print(json.dumps(result,sort_keys=True));return 0


def _closed_checkpoint_file(path):
    # Reuse private directory/regular-file checks, with a separate small byte bound.
    path=Path(path);_private_directory(path.parent)
    with os.fdopen(os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK),'rb') as source:
        info=os.fstat(source.fileno())
        if (not stat.S_ISREG(info.st_mode) or info.st_uid!=os.getuid() or info.st_nlink!=1 or
                stat.S_IMODE(info.st_mode)!=0o600 or not 0<info.st_size<=MAX_CHECKPOINT_BYTES):
            raise ValueError('owned private bounded checkpoint file required')
        data=source.read(MAX_CHECKPOINT_BYTES+1)
    if len(data)>MAX_CHECKPOINT_BYTES:raise ValueError('checkpoint exceeds bound')
    return data


if __name__=='__main__':raise SystemExit(main())
