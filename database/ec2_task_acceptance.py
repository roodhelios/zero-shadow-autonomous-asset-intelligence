"""Consume a fully verified EC2 task once in a retained recipient-local SQLite store."""

import argparse
from contextlib import contextmanager
import hashlib
import json
import os
from pathlib import Path
import sqlite3
import stat
import sys
import tempfile

from database.assessment_backup import _private_directory
from database.ec2_assessment import _canonical
from engine.discovery.ec2_task_issuance import _fixture_inputs, verify_issued_capture
from engine.discovery.osquery_collector import _publish, _read

APPLICATION_ID = 0x5A535443
MAX_DATABASE_BYTES = 64*1024*1024
MAX_TASKS = 10000
SCHEMA = '''CREATE TABLE task_acceptance (
 scope TEXT NOT NULL, account TEXT NOT NULL, region TEXT NOT NULL,
 audience TEXT NOT NULL, task_id TEXT NOT NULL,
 request_sha256 TEXT NOT NULL, accepted_at TEXT NOT NULL,
 review_sha256 TEXT NOT NULL, review_json TEXT NOT NULL,
 PRIMARY KEY(scope, account, region, audience, task_id)
) WITHOUT ROWID'''
IDENTITY = ('scope', 'account', 'region', 'audience', 'expected_task_id')


class TaskAlreadyAccepted(ValueError):
    """This task identity has already consumed its one acceptance in this store."""


def _identity(options):
    values = tuple(options[name] for name in IDENTITY)
    if (values[0] not in ('synthetic', 'owned', 'authorized') or
            any(type(value) is not str or not 0 < len(value) <= 100 for value in values)):
        raise ValueError('explicit bounded task identity required')
    return values


def _validate(connection):
    if (connection.execute('PRAGMA application_id').fetchone()[0] != APPLICATION_ID or
            connection.execute('PRAGMA user_version').fetchone()[0] != 1 or
            connection.execute('PRAGMA journal_mode').fetchone()[0] != 'delete' or
            connection.execute('PRAGMA page_size').fetchone()[0] != 4096):
        raise ValueError('selected task store format differs')
    objects = connection.execute("SELECT type,name,sql FROM sqlite_master WHERE name NOT LIKE 'sqlite_%'").fetchall()
    if objects != [('table', 'task_acceptance', SCHEMA)]:
        raise ValueError('selected task store schema differs')


@contextmanager
def _open(database):
    database = Path(database)
    _private_directory(database.parent)
    descriptor = os.open(database, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    connection = None
    try:
        info = os.fstat(descriptor)
        if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid() or info.st_nlink != 1 or
                stat.S_IMODE(info.st_mode) != 0o600 or not 0 < info.st_size <= MAX_DATABASE_BYTES):
            raise ValueError('owned private bounded single-link task store required')
        connection = sqlite3.connect(database.resolve().as_uri()+'?mode=rw', uri=True, timeout=5)
        current = database.lstat()
        if (current.st_dev, current.st_ino) != (info.st_dev, info.st_ino):
            raise ValueError('task store path changed while opening')
        connection.execute('PRAGMA trusted_schema=OFF')
        connection.execute('PRAGMA synchronous=FULL')
        yield connection
    finally:
        try:
            if connection is not None:
                connection.close()
        finally:
            os.close(descriptor)


def initialize(database):
    database = Path(database)
    _private_directory(database.parent)
    descriptor = os.open(database, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    os.close(descriptor)
    connection = None
    try:
        connection = sqlite3.connect(database)
        with connection:
            connection.execute('PRAGMA page_size=4096')
            connection.execute('PRAGMA journal_mode=DELETE')
            connection.execute('PRAGMA synchronous=FULL')
            connection.execute('PRAGMA application_id='+str(APPLICATION_ID))
            connection.execute('PRAGMA user_version=1')
            connection.execute(SCHEMA)
        connection.close()
        descriptor = os.open(database.parent, os.O_RDONLY | os.O_DIRECTORY)
        try:
            os.fsync(descriptor)
        finally:
            os.close(descriptor)
    except BaseException:
        if connection is not None:
            connection.close()
        database.unlink(missing_ok=True)
        raise
    return dict(status='ec2_task_store_initialized', local_store_only=True)


def _receipt(identity, row):
    request_pin, accepted_at, review_pin, data = row
    if (any(type(value) is not str for value in row) or
            not 0 < len(data) <= 16*1024*1024 or len(request_pin) != 64 or len(review_pin) != 64):
        raise ValueError('invalid stored receipt fields')
    if hashlib.sha256(data.encode('ascii')).hexdigest() != review_pin:
        raise ValueError('stored review digest differs')
    return dict(schema_version=1, report_type='accepted-ec2-task-receipt',
        task_context=dict(zip(IDENTITY, identity)), request_sha256=request_pin,
        accepted_at_selected_clock=accepted_at, review_sha256=review_pin, review=json.loads(data),
        one_time_acceptance_in_this_store=True, stored_review_not_reverified=True,
        interpretation='One acceptance recorded in this retained local store. The nested review '
            'records earlier selected-policy verification, not current revalidation. Trust storage, '
            'clock and policy selection. Deleting, replacing, rolling back or copying the store '
            'can defeat global one-time use. No AWS origin or remediation is established.')


def accept_capture(database, **inputs):
    # No store initialization or task reservation happens before complete native verification.
    report = verify_issued_capture(**inputs)
    identity = _identity(inputs)
    data = _canonical(report)
    if len(data.encode('ascii')) > 16*1024*1024:
        raise ValueError('verified review exceeds storage limit')
    pin = hashlib.sha256(data.encode('ascii')).hexdigest()
    with _open(database) as connection:
        connection.execute('BEGIN IMMEDIATE')
        _validate(connection)
        if connection.execute('SELECT 1 FROM task_acceptance WHERE scope=? AND account=? AND region=? AND audience=? AND task_id=?', identity).fetchone():
            raise TaskAlreadyAccepted('task already accepted in this store')
        if connection.execute('SELECT count(*) FROM task_acceptance').fetchone()[0] >= MAX_TASKS:
            raise ValueError('task store capacity reached')
        connection.execute('PRAGMA max_page_count='+str(MAX_DATABASE_BYTES//4096))
        connection.execute('INSERT INTO task_acceptance VALUES (?,?,?,?,?,?,?,?,?)',
            identity+(inputs['expected_request_sha256'], inputs['at'], pin, data))
        connection.commit()
    # The database is authoritative if a caller stops before receiving this result.
    return dict(status='ec2_task_capture_accepted', review_sha256=pin,
                one_time_acceptance_in_this_store=True, aws_source_verified=False)


def read_acceptance(database, **selection):
    identity = _identity(selection)
    with _open(database) as connection:
        connection.execute('BEGIN')
        _validate(connection)
        row = connection.execute('SELECT request_sha256,accepted_at,review_sha256,review_json FROM task_acceptance '
            'WHERE scope=? AND account=? AND region=? AND audience=? AND task_id=?', identity).fetchone()
    if row is None:
        raise ValueError('no accepted task for selected identity')
    return _receipt(identity, row)


def exercise():
    inputs, changed = _fixture_inputs()
    selection = {name:inputs[name] for name in IDENTITY}
    with tempfile.TemporaryDirectory(prefix='ec2-task-acceptance-') as directory:
        database = Path(directory)/'acceptance.sqlite'
        initialize(database)
        accepted = accept_capture(database, **inputs)
        try:
            accept_capture(database, **inputs)
        except TaskAlreadyAccepted:
            pass
        else:
            raise ValueError('accepted the task twice')
        try:
            accept_capture(database, **changed)
        except ValueError:
            pass
        else:
            raise ValueError('accepted an unissued task')
        receipt = read_acceptance(database, **selection)
        if receipt['review_sha256'] != accepted['review_sha256']:
            raise ValueError('retained receipt differs')
    return dict(status='durable_task_acceptance_exercise_passed', accepted_count=1,
        repeated_task_rejected=True, collector_substituted_task_rejected=True, receipt_recovered=True,
        one_time_acceptance_in_this_store=True, global_one_time_use_established=False,
        aws_source_verified=False, artifacts_retained=False)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    commands = parser.add_subparsers(dest='command', required=True)
    commands.add_parser('demo', allow_abbrev=False)
    init = commands.add_parser('init', allow_abbrev=False); init.add_argument('database', type=Path)
    accept = commands.add_parser('accept', allow_abbrev=False)
    accept.add_argument('database', type=Path)
    for name in ('export', 'roster', 'request', 'issuance', 'issuer_policy', 'claim', 'collector_policy'):
        accept.add_argument(name, type=Path)
    for name in ('request', 'issuance', 'issuer-policy', 'claim', 'collector-policy'):
        accept.add_argument('--expected-'+name+'-sha256', required=True)
    accept.add_argument('--at', required=True)
    read = commands.add_parser('read', allow_abbrev=False)
    read.add_argument('database', type=Path); read.add_argument('--output', type=Path, required=True)
    for command in (accept, read):
        command.add_argument('--scope', required=True, choices=('synthetic', 'owned', 'authorized'))
        for name in ('account', 'region', 'audience', 'expected-task-id'):
            command.add_argument('--'+name, required=True)
    args = vars(parser.parse_args(argv)); command = args.pop('command')
    try:
        if command == 'demo':
            result = exercise()
        elif command == 'init':
            result = initialize(**args)
        elif command == 'read':
            output = args.pop('output'); receipt = read_acceptance(**args)
            rendered = _canonical(receipt)+'\n'; _publish(output, rendered)
            result = dict(status='accepted_task_receipt_exported', output_sha256=hashlib.sha256(rendered.encode()).hexdigest())
        else:
            for name in ('export', 'roster', 'request', 'issuance', 'issuer_policy', 'claim', 'collector_policy'):
                args[name] = _read(args[name])
            result = accept_capture(**args)
        print(json.dumps(result, sort_keys=True))
    except (OSError, ValueError, TypeError, KeyError, sqlite3.DatabaseError, UnicodeError, RecursionError, OverflowError):
        print('error: task acceptance did not confirm success; inspect the private store and selected task receipt before retrying', file=sys.stderr)
        return 2
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
