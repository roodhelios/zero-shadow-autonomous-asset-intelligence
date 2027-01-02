"""Compare exact closed task-response backups without choosing a recovery winner."""

import argparse
from contextlib import closing
import json
from pathlib import Path
import sqlite3
import sys
import tempfile

from database import inventory_response_history as history
from database import inventory_task_authority as authority
from database.inventory_identity_responses import _json, _publish_json, _read_data

MAX_REPORT_BYTES = 512 * 1024


def compare(left, right, *, expected_journal_id, audience, expected_left_head_sha256,
            expected_right_head_sha256, expected_left_backup_sha256, expected_right_backup_sha256):
    # Validate every independent selector before reading either supplied store.
    history._identity(expected_journal_id); authority._identifier(audience)
    for pin in (expected_left_head_sha256, expected_right_head_sha256,
                expected_left_backup_sha256, expected_right_backup_sha256):
        history._pin(pin)
    entries = []
    with tempfile.TemporaryDirectory(prefix='task-history-compare-') as temporary:
        for side, source, head, backup in (
                ('left', left, expected_left_head_sha256, expected_left_backup_sha256),
                ('right', right, expected_right_head_sha256, expected_right_backup_sha256)):
            target = Path(temporary)/(side+'.sqlite')
            history.copy_history(source, target, expected_backup_sha256=backup,
                expected_journal_id=expected_journal_id, expected_head_sha256=head, audience=audience)
            # Read only the exact captured copy that passed complete history validation.
            with closing(history._open(target, writing=False)) as connection:
                connection.execute('BEGIN')
                rows, _ = history._read(connection, expected_journal_id, audience)
                entries.append([dict(sequence=row[0], report_sha256=row[2], event_sha256=row[4]) for row in rows])
    left_entries, right_entries = entries
    shared = 0
    for first, second in zip(left_entries, right_entries):
        if first != second: break
        shared += 1
    if shared == len(left_entries) == len(right_entries): relationship = 'same_history'
    elif shared == len(left_entries): relationship = 'left_is_prefix'
    elif shared == len(right_entries): relationship = 'right_is_prefix'
    else: relationship = 'diverged'
    result = dict(schema_version=1, report_type='task-response-backup-comparison',
        context_sha256=history._digest(dict(journal_id=expected_journal_id, audience=audience)),
        left_backup_sha256=expected_left_backup_sha256, right_backup_sha256=expected_right_backup_sha256,
        left_head_sha256=expected_left_head_sha256, right_head_sha256=expected_right_head_sha256,
        relationship=relationship, left_event_count=len(left_entries), right_event_count=len(right_entries),
        common_prefix_count=shared,
        common_ancestor_sha256=left_entries[shared-1]['event_sha256'] if shared else history._initial(expected_journal_id,audience),
        left_entries=left_entries, right_entries=right_entries,
        historical_signatures_reverified=False, latest_global_state_verified=False,
        winner_selected=False, stores_changed=False, recovery_authorized=False,
        accepted_ownership=False, remediation_performed=False)
    if len(_json(result))+1 > MAX_REPORT_BYTES:
        raise ValueError('complete comparison exceeds report bound')
    return result


def verify_comparison(left, right, received, *, expected_comparison_sha256, **selection):
    history._pin(expected_comparison_sha256)
    if (type(received) is not bytes or not 0 < len(received) <= MAX_REPORT_BYTES or
            authority.digest(received) != expected_comparison_sha256):
        raise ValueError('bounded independently pinned comparison required')
    supplied = authority._json(received, MAX_REPORT_BYTES)
    reproduced = compare(left, right, **selection)
    if _json(supplied) != _json(reproduced):
        raise ValueError('complete backup comparison did not reproduce')
    return reproduced


def _summary(report, status, **extra):
    return dict(status=status, **{key:report[key] for key in (
        'relationship','left_event_count','right_event_count','common_prefix_count',
        'historical_signatures_reverified','latest_global_state_verified','winner_selected',
        'stores_changed','recovery_authorized','accepted_ownership','remediation_performed')}, **extra)


def main(argv=None):
    parser=argparse.ArgumentParser(description=__doc__,allow_abbrev=False)
    commands=parser.add_subparsers(dest='command',required=True)
    commands.add_parser('demo',allow_abbrev=False)
    for name in ('compare','verify'):
        sub=commands.add_parser(name,allow_abbrev=False)
        for side in ('left','right'):
            sub.add_argument('--'+side,type=Path,required=True)
            for kind in ('head','backup'):
                sub.add_argument('--expected-'+side+'-'+kind+'-sha256',required=True)
        sub.add_argument('--expected-journal-id',required=True);sub.add_argument('--audience',required=True)
        if name=='compare':sub.add_argument('--output',type=Path,required=True)
        else:
            sub.add_argument('--comparison',type=Path,required=True)
            sub.add_argument('--expected-comparison-sha256',required=True)
    args=vars(parser.parse_args(argv));command=args.pop('command')
    try:
        if command=='demo':
            from engine.demo_task_authority import exercise
            result=exercise(retain_history=True,compare_backups=True)
        elif command=='compare':
            output=args.pop('output');report=compare(**args)
            pin=_publish_json(output,report,MAX_REPORT_BYTES)
            result=_summary(report,'task_response_backups_compared',comparison_sha256=pin)
        else:
            received=_read_data(args.pop('comparison'),MAX_REPORT_BYTES)
            report=verify_comparison(received=received,**args)
            result=_summary(report,'task_response_backup_comparison_reproduced')
    except (OSError,ValueError,TypeError,KeyError,sqlite3.DatabaseError,UnicodeError,RecursionError,OverflowError):
        print('error: backup comparison unavailable; inspect private stores and independent byte, head and context selections',file=sys.stderr)
        return 2
    print(json.dumps(result,sort_keys=True));return 0


if __name__=='__main__':raise SystemExit(main())
