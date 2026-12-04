"""Commit task consumption in a retained journal before updating a working mirror."""

import argparse
import json
import os
from pathlib import Path
import sqlite3
import sys
import tempfile

from database import ec2_task_acceptance as tasks


def _distinct(journal, mirror):
    if Path(journal).resolve() == Path(mirror).resolve() or os.path.samefile(journal, mirror):
        raise ValueError('journal and working mirror must be distinct existing stores')


def _journal_row(journal, identity):
    with tasks._open(journal) as connection:
        connection.execute('BEGIN')
        tasks._validate(connection)
        row = connection.execute('SELECT request_sha256,accepted_at,review_sha256,review_json '
            'FROM task_acceptance WHERE scope=? AND account=? AND region=? AND audience=? AND task_id=?',
            identity).fetchone()
    if row is None:
        raise ValueError('selected journal has no consumed task receipt')
    receipt = tasks._receipt(identity, row)
    if tasks._canonical(receipt['review']) != row[3]:
        raise ValueError('stored journal review is not canonical')
    return row


def _mirror_row(mirror, identity, row):
    with tasks._open(mirror) as connection:
        connection.execute('BEGIN IMMEDIATE')
        tasks._validate(connection)
        previous = connection.execute('SELECT request_sha256,accepted_at,review_sha256,review_json '
            'FROM task_acceptance WHERE scope=? AND account=? AND region=? AND audience=? AND task_id=?',
            identity).fetchone()
        if previous is not None:
            if previous != row:
                raise ValueError('working mirror has a conflicting receipt; preserve both stores')
            return False
        if connection.execute('SELECT count(*) FROM task_acceptance').fetchone()[0] >= tasks.MAX_TASKS:
            raise ValueError('working mirror capacity reached')
        connection.execute('PRAGMA max_page_count='+str(tasks.MAX_DATABASE_BYTES//4096))
        connection.execute('INSERT INTO task_acceptance VALUES(?,?,?,?,?,?,?,?,?)', identity+row)
        connection.commit()
    return True


def sync_receipt(journal, mirror, **selection):
    """Repair one mirror receipt from trusted retained state, without re-acceptance."""
    _distinct(journal, mirror)
    identity = tasks._identity(selection)
    row = _journal_row(journal, identity)
    inserted = _mirror_row(mirror, identity, row)
    return dict(status='journal_task_receipt_synchronized', mirror_receipt_inserted=inserted,
        review_sha256=row[2], historical_signatures_reverified=False,
        journal_rollback_protection=False, global_one_time_use_established=False)


def accept_journaled(journal, mirror, **inputs):
    _distinct(journal, mirror)
    # Complete issuer/collector verification and the authoritative commit use the native consumer.
    accepted = tasks.accept_capture(journal, **inputs)
    selection = {name:inputs[name] for name in tasks.IDENTITY}
    # Failure or process exit here leaves journal consumption authoritative. Never undo it.
    synchronized = sync_receipt(journal, mirror, **selection)
    return dict(status='journaled_task_capture_accepted', review_sha256=accepted['review_sha256'],
        journal_consumption_committed=True, mirror_receipt_inserted=synchronized['mirror_receipt_inserted'],
        all_acceptors_must_share_retained_journal=True, writer_fencing_implemented=False,
        journal_rollback_protection=False, global_one_time_use_established=False, aws_source_verified=False)


def exercise():
    inputs, _ = tasks._fixture_inputs()
    selection = {name:inputs[name] for name in tasks.IDENTITY}
    with tempfile.TemporaryDirectory(prefix='journaled-task-') as directory:
        root = Path(directory); journal, mirror = root/'journal.sqlite', root/'working.sqlite'
        tasks.initialize(journal); tasks.initialize(mirror)
        older = mirror.read_bytes()
        accept_journaled(journal, mirror, **inputs)
        mirror.write_bytes(older)
        try:
            accept_journaled(journal, mirror, **inputs)
        except tasks.TaskAlreadyAccepted:
            pass
        else:
            raise ValueError('working-store rollback allowed duplicate consumption')
        repaired = sync_receipt(journal, mirror, **selection)
        receipt = tasks.read_acceptance(mirror, **selection)
        if receipt['review_sha256'] != repaired['review_sha256']:
            raise ValueError('mirror repair differs from journal receipt')
    return dict(status='journaled_task_acceptance_exercise_passed',
        working_store_rollback_replay_rejected=True, mirror_receipt_recovered=True,
        journal_rollback_protection=False, writer_fencing_implemented=False,
        global_one_time_use_established=False, aws_source_verified=False, artifacts_retained=False)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    commands = parser.add_subparsers(dest='command', required=True)
    commands.add_parser('demo', allow_abbrev=False)
    accept = commands.add_parser('accept', allow_abbrev=False)
    sync = commands.add_parser('sync', allow_abbrev=False)
    for command in (accept, sync):
        command.add_argument('journal', type=Path); command.add_argument('mirror', type=Path)
        command.add_argument('--scope', required=True, choices=('synthetic','owned','authorized'))
        for name in ('account', 'region', 'audience', 'expected-task-id'):
            command.add_argument('--'+name, required=True)
    for name in ('export', 'roster', 'request', 'issuance', 'issuer_policy', 'claim', 'collector_policy'):
        accept.add_argument(name, type=Path)
    for name in ('request', 'issuance', 'issuer-policy', 'claim', 'collector-policy'):
        accept.add_argument('--expected-'+name+'-sha256', required=True)
    accept.add_argument('--at', required=True)
    args = vars(parser.parse_args(argv)); command = args.pop('command')
    try:
        if command == 'demo': result = exercise()
        elif command == 'sync': result = sync_receipt(**args)
        else:
            for name in ('export', 'roster', 'request', 'issuance', 'issuer_policy', 'claim', 'collector_policy'):
                args[name] = tasks._read(args[name])
            result = accept_journaled(**args)
    except (OSError, ValueError, TypeError, KeyError, sqlite3.DatabaseError, UnicodeError,
            RecursionError, OverflowError):
        print('error: journaled task operation did not confirm success. Preserve the journal and inspect '
              'its selected receipt; consumption may have committed before mirror failure.', file=sys.stderr)
        return 2
    print(json.dumps(result, sort_keys=True)); return 0


if __name__ == '__main__': raise SystemExit(main())
