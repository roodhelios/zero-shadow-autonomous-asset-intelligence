"""Retain fully reproduced response reviews in a separate recipient-local history."""

import argparse
from contextlib import closing
import json
import os
from pathlib import Path
import re
import sqlite3
import stat
import sys
import tempfile
import uuid

from database import inventory_task_authority as authority
from database import inventory_task_review as review

MAX_EVENTS = 1000
MAX_DATABASE_BYTES = 80 * 1024 * 1024
SCHEMA = {
    'response_history_identity': 'CREATE TABLE response_history_identity (journal_id TEXT PRIMARY KEY, audience TEXT NOT NULL)',
    'response_history_events': 'CREATE TABLE response_history_events (sequence INTEGER PRIMARY KEY, predecessor TEXT NOT NULL, report_sha256 TEXT NOT NULL, report BLOB NOT NULL, event_sha256 TEXT NOT NULL UNIQUE)',
}


def _pin(value):
    if type(value) is not str or re.fullmatch('[0-9a-f]{64}', value) is None:
        raise ValueError('independent lowercase SHA-256 required')
    return value


def _identity(value):
    if type(value) is not str or str(uuid.UUID(value)) != value:
        raise ValueError('canonical independently selected journal ID required')
    return value


def _digest(value):
    return authority.digest(review._render(value))


def _initial(journal_id, audience):
    return _digest(dict(purpose='inventory-response-history-v1', journal_id=journal_id, audience=audience))


def _event(journal_id, sequence, predecessor, report_pin):
    return _digest(dict(journal_id=journal_id, sequence=sequence, predecessor=predecessor,
                        report_sha256=report_pin))


def _file(path):
    if os.name != 'posix': raise ValueError('private response history requires POSIX')
    path = Path(path).absolute()
    info = path.lstat()
    if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid() or info.st_nlink != 1 or
            stat.S_IMODE(info.st_mode) != 0o600 or info.st_size > MAX_DATABASE_BYTES):
        raise ValueError('owned bounded private single-link journal required')
    for suffix in ('-wal', '-shm', '-journal'):
        sidecar = Path(str(path)+suffix)
        if sidecar.exists() or sidecar.is_symlink():
            raise ValueError('close journal writers before selecting the history')
    return path


def _open(path, *, writing):
    path = _file(path)
    connection = sqlite3.connect(path.as_uri()+('?mode=rw' if writing else '?mode=ro'),
                                 uri=True, timeout=10, isolation_level=None)
    try:
        connection.execute('PRAGMA trusted_schema=OFF')
        if not writing: connection.execute('PRAGMA query_only=ON')
        if connection.execute('PRAGMA journal_mode').fetchone()[0] != 'delete':
            raise ValueError('rollback-journal history required')
        if writing:
            connection.execute('PRAGMA synchronous=FULL')
        return connection
    except Exception:
        connection.close(); raise


def _read(connection, journal_id, audience):
    _identity(journal_id); authority._identifier(audience)
    objects = connection.execute("SELECT name,type,sql FROM sqlite_schema WHERE name NOT LIKE 'sqlite_%' LIMIT 3").fetchall()
    if sorted(objects) != sorted((name,'table',sql) for name,sql in SCHEMA.items()):
        raise ValueError('exact response-history schema required')
    if connection.execute('SELECT journal_id,audience FROM response_history_identity LIMIT 2').fetchall() != [(journal_id,audience)]:
        raise ValueError('journal differs from independently selected identity or audience')
    rows = connection.execute('SELECT sequence,predecessor,report_sha256,report,event_sha256 '
                              'FROM response_history_events ORDER BY sequence LIMIT ?', (MAX_EVENTS+1,)).fetchall()
    if len(rows) > MAX_EVENTS: raise ValueError('history event bound exceeded')
    head = _initial(journal_id, audience)
    for number, row in enumerate(rows, 1):
        sequence, parent, report_pin, raw, event_pin = row
        if (type(sequence) is not int or sequence != number or parent != head or type(raw) is not bytes or
                len(raw) > 64*1024 or authority.digest(raw) != _pin(report_pin) or
                _event(journal_id, number, head, report_pin) != _pin(event_pin)):
            raise ValueError('complete ordered history did not reproduce')
        value = authority._json(raw, 64*1024)
        if (value.get('report_type') != 'enrolled-task-response-review' or value.get('audience') != audience or
                value.get('enrolled_team_key_verified') is not True or
                any(value.get(key) is not False for key in
                    ('accepted_ownership','remediation_performed','reviewer_identity_verified','team_consent_verified'))):
            raise ValueError('stored review boundary differs')
        head = event_pin
    return rows, head


def _receipt(journal_id, head, count, *, recovered=False):
    return dict(status='response_history_retained', journal_id=journal_id,
        head_sha256=head, event_count=count, exact_retry_recovered=recovered,
        historical_signatures_reverified=False, latest_global_state_verified=False,
        accepted_ownership=False, remediation_performed=False)


def initialize(path, *, audience):
    if os.name != 'posix': raise ValueError('private response history requires POSIX')
    authority._identifier(audience)
    path = Path(path).absolute()
    descriptor = os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY | os.O_NOFOLLOW, 0o600)
    os.close(descriptor)
    try:
        journal_id = str(uuid.uuid4())
        with closing(_open(path, writing=True)) as connection:
            connection.execute('BEGIN IMMEDIATE')
            for sql in SCHEMA.values(): connection.execute(sql)
            connection.execute('INSERT INTO response_history_identity VALUES (?,?)',(journal_id,audience))
            connection.commit()
        return dict(_receipt(journal_id,_initial(journal_id,audience),0),status='response_history_initialized')
    except Exception:
        path.unlink(missing_ok=True); raise


def inspect(path, *, expected_journal_id, expected_head_sha256, audience):
    _pin(expected_head_sha256)
    with closing(_open(path, writing=False)) as connection:
        connection.execute('BEGIN')
        rows, head = _read(connection, expected_journal_id, audience)
        if head != expected_head_sha256: raise ValueError('history differs from independent head pin')
    return dict(_receipt(expected_journal_id,head,len(rows)), status='response_history_reproduced')


def retain_review(path, database, export_data, packet_data, response_data, attestation_data, report_data, *,
                  expected_journal_id, expected_head_sha256, expected_report_sha256, **options):
    """Reverify the selected review before serializing one exact predecessor update."""
    _identity(expected_journal_id); _pin(expected_head_sha256)
    authority.check_retained_review(database,export_data,packet_data,response_data,attestation_data,report_data,
                                   expected_report_sha256=expected_report_sha256,**options)
    with closing(_open(path, writing=True)) as connection:
        connection.execute('BEGIN IMMEDIATE')
        rows, head = _read(connection, expected_journal_id, options['audience'])
        if rows and rows[-1][2] == expected_report_sha256 and expected_head_sha256 in (head,rows[-1][1]):
            # Rechecking original evidence above is required even when recovering a lost receipt.
            return _receipt(expected_journal_id,head,len(rows),recovered=True)
        if head != expected_head_sha256: raise ValueError('selected predecessor is stale or conflicting')
        if any(row[2] == expected_report_sha256 for row in rows):
            raise ValueError('report already exists earlier in this history')
        if len(rows) >= MAX_EVENTS: raise ValueError('history is full')
        page_size = connection.execute('PRAGMA page_size').fetchone()[0]
        connection.execute('PRAGMA max_page_count='+str(MAX_DATABASE_BYTES//page_size))
        new_head = _event(expected_journal_id,len(rows)+1,head,expected_report_sha256)
        connection.execute('INSERT INTO response_history_events VALUES (?,?,?,?,?)',
                           (len(rows)+1,head,expected_report_sha256,report_data,new_head))
        connection.commit()
        return _receipt(expected_journal_id,new_head,len(rows)+1)


def copy_history(path, output, *, expected_backup_sha256=None, **selection):
    """Copy a closed selected history, then verify the private staged copy before publication."""
    if expected_backup_sha256 is not None: _pin(expected_backup_sha256)
    source = _file(path)
    with os.fdopen(os.open(source, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), 'rb') as stream:
        info = os.fstat(stream.fileno())
        if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid() or
                stat.S_IMODE(info.st_mode) != 0o600 or info.st_nlink != 1):
            raise ValueError('private regular history required')
        raw = stream.read(MAX_DATABASE_BYTES+1)
    if len(raw) != info.st_size or len(raw) > MAX_DATABASE_BYTES:
        raise ValueError('closed bounded history required')
    digest = authority.digest(raw)
    if expected_backup_sha256 is not None and digest != expected_backup_sha256:
        raise ValueError('backup differs from independent byte pin')
    output = Path(output).absolute()
    for suffix in ('-wal', '-shm', '-journal'):
        sidecar = Path(str(output)+suffix)
        if sidecar.exists() or sidecar.is_symlink():
            raise ValueError('new destination must have no SQLite sidecars')
    descriptor, name = tempfile.mkstemp(prefix='.response-history-', dir=output.parent)
    stage = Path(name)
    try:
        with os.fdopen(descriptor, 'wb') as stream:
            stream.write(raw)
        result = inspect(stage, **selection)
        os.link(stage, output)
    finally:
        stage.unlink(missing_ok=True)
    return dict(result, status='response_history_backup_restored' if expected_backup_sha256 is not None
                else 'response_history_backup_created', backup_sha256=digest,
                backup_latest_verified=False)


def verify_backup(path, *, expected_backup_sha256, **selection):
    """Check captured backup bytes without retaining a restored destination."""
    with tempfile.TemporaryDirectory(prefix='response-backup-check-') as temporary:
        result=copy_history(path,Path(temporary)/'checked.sqlite',
            expected_backup_sha256=expected_backup_sha256,**selection)
    return dict(result,status='response_history_backup_verified',artifacts_retained=False)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__,allow_abbrev=False)
    commands = parser.add_subparsers(dest='command',required=True)
    commands.add_parser('demo',allow_abbrev=False)
    commands.add_parser('recovery-demo',allow_abbrev=False)
    for name in ('initialize','inspect','backup','restore','verify-backup'):
        sub = commands.add_parser(name,allow_abbrev=False)
        sub.add_argument('journal',type=Path);sub.add_argument('--audience',required=True)
        if name != 'initialize':
            sub.add_argument('--expected-journal-id',required=True)
            sub.add_argument('--expected-head-sha256',required=True)
        if name in ('backup','restore'):sub.add_argument('--output',type=Path,required=True)
        if name in ('restore','verify-backup'):sub.add_argument('--expected-backup-sha256',required=True)
    args=parser.parse_args(argv)
    try:
        if args.command in ('demo','recovery-demo'):
            from engine.demo_task_authority import exercise
            result=exercise(retain_history=True,recover_backup=args.command=='recovery-demo')
        elif args.command == 'initialize':result=initialize(args.journal,audience=args.audience)
        elif args.command == 'verify-backup':
            result=verify_backup(args.journal,expected_backup_sha256=args.expected_backup_sha256,
                expected_journal_id=args.expected_journal_id,
                expected_head_sha256=args.expected_head_sha256,audience=args.audience)
        elif args.command in ('backup','restore'):
            result=copy_history(args.journal,args.output,
                expected_backup_sha256=args.expected_backup_sha256 if args.command == 'restore' else None,
                expected_journal_id=args.expected_journal_id,
                expected_head_sha256=args.expected_head_sha256,audience=args.audience)
        else:result=inspect(args.journal,expected_journal_id=args.expected_journal_id,
                           expected_head_sha256=args.expected_head_sha256,audience=args.audience)
    except (OSError,ValueError,TypeError,KeyError,sqlite3.DatabaseError,UnicodeError,RecursionError,OverflowError):
        print('error: response history unavailable; inspect private journal, identity, head and selections',file=sys.stderr)
        return 2
    print(json.dumps(result,sort_keys=True));return 0


if __name__ == '__main__':raise SystemExit(main())
