"""Bind journal-first task consumption to an independently selected journal identity."""

import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import secrets
import sqlite3
import sys
import tempfile

from database import ec2_task_acceptance as tasks
from database import ec2_task_journal as journal
from database import ec2_task_recovery as recovery

APPLICATION_ID = 0x5A534A32
IDENTITY_SCHEMA = '''CREATE TABLE journal_identity (
 singleton INTEGER PRIMARY KEY CHECK(singleton=1), journal_id TEXT NOT NULL
)'''
ENROLLMENT_LIMIT = 4096
PURPOSE = 'zero-shadow-authoritative-task-journal-v2'


def _encode(value):
    return (tasks._canonical(value)+'\n').encode('ascii')


def _context(scope, account, region, audience):
    if (scope not in ('synthetic','owned','authorized') or type(account) is not str or
            re.fullmatch('[0-9]{12}',account) is None or type(region) is not str or
            re.fullmatch('[a-z]{2}(?:-[a-z]+)+-[1-9][0-9]*',region) is None or
            type(audience) is not str or re.fullmatch('[A-Za-z0-9][A-Za-z0-9_.-]{0,63}',audience) is None):
        raise ValueError('explicit journal context required')
    return scope,account,region,audience


def _validate(connection, selected=None):
    if (connection.execute('PRAGMA application_id').fetchone()!=(APPLICATION_ID,) or
            connection.execute('PRAGMA user_version').fetchone()!=(2,) or
            connection.execute('PRAGMA journal_mode').fetchone()!=('delete',) or
            connection.execute('PRAGMA page_size').fetchone()!=(4096,)):
        raise ValueError('enrolled journal format differs')
    objects=connection.execute("SELECT type,name,sql FROM sqlite_master WHERE name NOT GLOB "
        "'sqlite_*' ORDER BY name").fetchall()
    if objects!=[('table','journal_identity',IDENTITY_SCHEMA),('table','task_acceptance',tasks.SCHEMA)]:
        raise ValueError('enrolled journal schema differs')
    rows=connection.execute('SELECT singleton,journal_id FROM journal_identity').fetchall()
    if (len(rows)!=1 or rows[0][0]!=1 or type(rows[0][1]) is not str or
            re.fullmatch('[0-9a-f]{32}',rows[0][1]) is None):
        raise ValueError('exact persisted journal identity required')
    if selected is not None and rows[0][1]!=selected['journal_id']:
        raise ValueError('selected journal identity differs from enrollment')
    return rows[0][1]


def initialize(database):
    database=Path(database);recovery._private_directory(database.parent)
    if any(os.path.lexists(str(database)+suffix) for suffix in ('','-journal','-wal','-shm')):
        raise ValueError('new enrolled journal path required')
    with tempfile.TemporaryDirectory(prefix='enrolled-journal-init-') as directory:
        path=Path(directory)/'journal.sqlite';tasks.initialize(path)
        with tasks._open(path) as connection:
            with connection:
                connection.execute(IDENTITY_SCHEMA)
                connection.execute('INSERT INTO journal_identity VALUES(1,?)',(secrets.token_hex(16),))
                connection.execute('PRAGMA user_version=2')
                connection.execute('PRAGMA application_id='+str(APPLICATION_ID))
            _validate(connection)
        recovery._publish(database,recovery._closed(path))
    return dict(status='enrolled_task_journal_initialized',legacy_v1_format_rejected=True)


def enroll(database, output, *, scope, account, region, audience):
    context=_context(scope,account,region,audience)
    with tasks._open(database) as connection:
        connection.execute('BEGIN');identity=_validate(connection)
        if connection.execute('SELECT 1 FROM task_acceptance WHERE scope!=? OR account!=? OR region!=? '
            'OR audience!=? LIMIT 1',context).fetchone():
            raise ValueError('existing receipts differ from selected journal context')
    document=dict(schema_version=1,purpose=PURPOSE,journal_id=identity,
                  scope=scope,account=account,region=region,audience=audience)
    raw=_encode(document);output=Path(output);recovery._private_directory(output.parent)
    recovery._publish(output,raw)
    return dict(status='task_journal_enrollment_created',enrollment_sha256=hashlib.sha256(raw).hexdigest(),
                independent_retention_required=True,global_one_time_use_established=False)


def _selected(raw, pin):
    if (type(raw) is not bytes or not 0<len(raw)<=ENROLLMENT_LIMIT or type(pin) is not str or
            re.fullmatch('[0-9a-f]{64}',pin) is None or hashlib.sha256(raw).hexdigest()!=pin):
        raise ValueError('independently pinned enrollment required')
    value=json.loads(raw.decode('ascii'),object_pairs_hook=recovery._unique_fields)
    if (type(value) is not dict or set(value)!={'schema_version','purpose','journal_id',
            'scope','account','region','audience'} or type(value['schema_version']) is not int or
            value['schema_version']!=1 or value['purpose']!=PURPOSE or
            type(value['journal_id']) is not str or re.fullmatch('[0-9a-f]{32}',value['journal_id']) is None):
        raise ValueError('unsupported enrolled journal selection')
    _context(*(value[k] for k in ('scope','account','region','audience')))
    if raw!=_encode(value):raise ValueError('canonical enrollment bytes required')
    return value


def _selection(selected, inputs):
    identity=tasks._identity(inputs)
    if identity[:4]!=tuple(selected[k] for k in ('scope','account','region','audience')):
        raise ValueError('task context differs from enrolled journal role')
    return identity


def _row(database, selected, identity):
    with tasks._open(database) as connection:
        connection.execute('BEGIN');_validate(connection,selected)
        row=connection.execute('SELECT request_sha256,accepted_at,review_sha256,review_json '
            'FROM task_acceptance WHERE scope=? AND account=? AND region=? AND audience=? AND task_id=?',
            identity).fetchone()
    if row is None:raise ValueError('no consumed task receipt in enrolled journal')
    receipt=tasks._receipt(identity,row)
    if tasks._canonical(receipt['review'])!=row[3]:raise ValueError('noncanonical stored review')
    return row


def sync(database, mirror, enrollment, *, expected_enrollment_sha256, **selection):
    selected=_selected(enrollment,expected_enrollment_sha256)
    identity=_selection(selected,selection);journal._distinct(database,mirror)
    row=_row(database,selected,identity)
    inserted=journal._mirror_row(mirror,identity,row)
    return dict(status='enrolled_journal_receipt_synchronized',mirror_receipt_inserted=inserted,
        review_sha256=row[2],historical_signatures_reverified=False,
        journal_rollback_protection=False,global_one_time_use_established=False)


def accept(database, mirror, enrollment, *, expected_enrollment_sha256, **inputs):
    selected=_selected(enrollment,expected_enrollment_sha256)
    identity=_selection(selected,inputs);journal._distinct(database,mirror)
    report=tasks.verify_issued_capture(**inputs)
    data=tasks._canonical(report)
    if len(data.encode('ascii'))>16*1024*1024:raise ValueError('verified review exceeds storage bound')
    pin=hashlib.sha256(data.encode('ascii')).hexdigest()
    with tasks._open(database) as connection:
        connection.execute('BEGIN IMMEDIATE');_validate(connection,selected)
        if connection.execute('SELECT 1 FROM task_acceptance WHERE scope=? AND account=? AND region=? '
            'AND audience=? AND task_id=?',identity).fetchone():raise tasks.TaskAlreadyAccepted('task consumed')
        if connection.execute('SELECT count(*) FROM task_acceptance').fetchone()[0]>=tasks.MAX_TASKS:
            raise ValueError('journal capacity reached')
        connection.execute('PRAGMA max_page_count='+str(tasks.MAX_DATABASE_BYTES//4096))
        connection.execute('INSERT INTO task_acceptance VALUES(?,?,?,?,?,?,?,?,?)',
                           identity+(inputs['expected_request_sha256'],inputs['at'],pin,data))
        connection.commit()
    result=sync(database,mirror,enrollment,expected_enrollment_sha256=expected_enrollment_sha256,
                **{k:inputs[k] for k in tasks.IDENTITY})
    return dict(status='enrolled_journal_task_accepted',journal_consumption_committed=True,
        mirror_receipt_inserted=result['mirror_receipt_inserted'],review_sha256=pin,
        legacy_v1_writers_rejected=True,global_writer_fencing=False,
        journal_rollback_protection=False,global_one_time_use_established=False,aws_source_verified=False)


def main(argv=None):
    parser=argparse.ArgumentParser(description=__doc__,allow_abbrev=False)
    commands=parser.add_subparsers(dest='command',required=True)
    init=commands.add_parser('init',allow_abbrev=False);init.add_argument('database',type=Path)
    enrollment=commands.add_parser('enroll',allow_abbrev=False)
    enrollment.add_argument('database',type=Path);enrollment.add_argument('--output',type=Path,required=True)
    for name in ('scope','account','region','audience'):enrollment.add_argument('--'+name,required=True)
    for name in ('accept','sync'):
        command=commands.add_parser(name,allow_abbrev=False)
        for field in ('database','mirror','enrollment'):command.add_argument(field,type=Path)
        command.add_argument('--expected-enrollment-sha256',required=True)
        for field in ('scope','account','region','audience','expected-task-id'):
            command.add_argument('--'+field,required=True)
        if name=='accept':
            for field in ('export','roster','request','issuance','issuer_policy','claim','collector_policy'):
                command.add_argument(field,type=Path)
            for field in ('request','issuance','issuer-policy','claim','collector-policy'):
                command.add_argument('--expected-'+field+'-sha256',required=True)
            command.add_argument('--at',required=True)
    args=vars(parser.parse_args(argv));command=args.pop('command')
    try:
        if command=='init':result=initialize(**args)
        elif command=='enroll':result=enroll(**args)
        else:
            args['enrollment']=recovery._closed_checkpoint_file(args['enrollment'])
            if command=='accept':
                for name in ('export','roster','request','issuance','issuer_policy','claim','collector_policy'):
                    args[name]=tasks._read(args[name])
            result=(accept if command=='accept' else sync)(**args)
    except (OSError,ValueError,TypeError,KeyError,sqlite3.DatabaseError,UnicodeError,RecursionError,OverflowError):
        print('error: enrolled journal operation did not confirm success. Preserve the journal; '
              'consumption may have committed before mirror failure.',file=sys.stderr)
        return 2
    print(json.dumps(result,sort_keys=True));return 0


if __name__=='__main__':raise SystemExit(main())
