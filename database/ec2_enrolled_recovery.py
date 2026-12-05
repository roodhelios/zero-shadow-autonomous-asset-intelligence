"""Retain and restore an enrolled journal under independently selected exact-state pins."""

import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import sqlite3
import sys
import tempfile

from database import ec2_enrolled_journal as enrolled
from database import ec2_task_acceptance as tasks
from database import ec2_task_recovery as recovery


def _document(data, selected, enrollment_pin):
    def validate(connection):
        enrolled._validate(connection,selected)
        context=tuple(selected[k] for k in ('scope','account','region','audience'))
        if connection.execute('SELECT 1 FROM task_acceptance WHERE scope!=? OR account!=? OR region!=? '
            'OR audience!=? LIMIT 1',context).fetchone():
            raise ValueError('receipt outside enrolled journal context')
    count,state=recovery._inspect(data,validator=validate)
    return dict(schema_version=2,report_type='enrolled-task-journal-recovery-checkpoint',
        enrollment_sha256=enrollment_pin,journal_id=selected['journal_id'],
        database_sha256=hashlib.sha256(data).hexdigest(),database_size_bytes=len(data),
        acceptance_count=count,acceptance_state_sha256=state,
        stored_reviews_reverified=False,requires_quiesced_writers=True)


def checkpoint(database, output, enrollment, *, expected_enrollment_sha256):
    selected=enrolled._selected(enrollment,expected_enrollment_sha256)
    output=Path(output);recovery._private_directory(output.parent)
    data=recovery._closed(database)
    document=_document(data,selected,expected_enrollment_sha256)
    raw=enrolled._encode(document);recovery._publish(output,raw)
    return dict(status='enrolled_journal_checkpoint_created',checkpoint_sha256=hashlib.sha256(raw).hexdigest(),
                acceptance_count=document['acceptance_count'],independent_retention_required=True)


def copy_store(source, destination, enrollment, checkpoint_data, *, expected_enrollment_sha256,
               expected_checkpoint_sha256, restoring=False):
    # No incoming checkpoint JSON is interpreted. The full canonical expected bytes must match.
    if (type(checkpoint_data) is not bytes or not 0<len(checkpoint_data)<=recovery.MAX_CHECKPOINT_BYTES or
            type(expected_checkpoint_sha256) is not str or
            re.fullmatch('[0-9a-f]{64}',expected_checkpoint_sha256) is None or
            hashlib.sha256(checkpoint_data).hexdigest()!=expected_checkpoint_sha256 or type(restoring) is not bool):
        raise ValueError('independently pinned bounded checkpoint required')
    selected=enrolled._selected(enrollment,expected_enrollment_sha256)
    destination=Path(destination);recovery._private_directory(destination.parent)
    if any(os.path.lexists(str(destination)+s) for s in ('','-journal','-wal','-shm')):
        raise ValueError('new recovery destination required')
    data=recovery._closed(source);document=_document(data,selected,expected_enrollment_sha256)
    if checkpoint_data!=enrolled._encode(document):
        raise ValueError('complete enrolled journal state differs from selected checkpoint')
    recovery._publish(destination,data)
    return dict(status='enrolled_journal_restored' if restoring else 'enrolled_journal_backup_created',
        acceptance_count=document['acceptance_count'],exact_bytes_published=True,
        stored_reviews_reverified=False,latest_checkpoint_verified=False,
        global_writer_fencing=False,global_one_time_use_established=False)


def exercise():
    inputs,_=tasks._fixture_inputs();selection={k:inputs[k] for k in tasks.IDENTITY}
    with tempfile.TemporaryDirectory(prefix='enrolled-journal-recovery-') as directory:
        root=Path(directory);database=root/'journal.sqlite';mirror=root/'mirror.sqlite'
        enrolled.initialize(database);tasks.initialize(mirror);empty_mirror=mirror.read_bytes()
        created=enrolled.enroll(database,root/'enrollment.json',**{k:inputs[k] for k in
            ('scope','account','region','audience')})
        enrollment=(root/'enrollment.json').read_bytes();settings=dict(expected_enrollment_sha256=created['enrollment_sha256'])
        enrolled.accept(database,mirror,enrollment,**settings,**inputs)
        captured=checkpoint(database,root/'checkpoint.json',enrollment,**settings)
        raw=(root/'checkpoint.json').read_bytes();options=settings|dict(expected_checkpoint_sha256=captured['checkpoint_sha256'])
        copy_store(database,root/'backup.sqlite',enrollment,raw,**options)
        original=database.read_bytes();database.unlink()
        copy_store(root/'backup.sqlite',database,enrollment,raw,restoring=True,**options)
        mirror.write_bytes(empty_mirror)
        try:enrolled.accept(database,mirror,enrollment,**settings,**inputs)
        except tasks.TaskAlreadyAccepted:pass
        else:raise ValueError('restored enrolled journal accepted consumed task')
        enrolled.sync(database,mirror,enrollment,**settings,**selection)
        if database.read_bytes()!=original:raise ValueError('journal restore differs')
    return dict(status='enrolled_journal_recovery_exercise_passed',acceptance_count=1,
        original_journal_removed=True,exact_bytes_restored=True,mirror_receipt_recovered=True,
        duplicate_rejected=True,latest_checkpoint_verified=False,global_writer_fencing=False,
        global_one_time_use_established=False,aws_source_verified=False,artifacts_retained=False)


def main(argv=None):
    parser=argparse.ArgumentParser(description=__doc__,allow_abbrev=False)
    commands=parser.add_subparsers(dest='command',required=True);commands.add_parser('demo',allow_abbrev=False)
    make=commands.add_parser('checkpoint',allow_abbrev=False)
    make.add_argument('database',type=Path);make.add_argument('enrollment',type=Path)
    make.add_argument('--output',type=Path,required=True);make.add_argument('--expected-enrollment-sha256',required=True)
    for name in ('backup','restore'):
        command=commands.add_parser(name,allow_abbrev=False)
        for field in ('source','enrollment','checkpoint_file'):command.add_argument(field,type=Path)
        command.add_argument('--output',type=Path,required=True)
        for field in ('enrollment','checkpoint'):command.add_argument('--expected-'+field+'-sha256',required=True)
    args=vars(parser.parse_args(argv));command=args.pop('command')
    try:
        if command=='demo':result=exercise()
        else:
            args['enrollment']=recovery._closed_checkpoint_file(args['enrollment'])
            if command=='checkpoint':result=checkpoint(**args)
            else:result=copy_store(args.pop('source'),args.pop('output'),
                checkpoint_data=recovery._closed_checkpoint_file(args.pop('checkpoint_file')),
                restoring=command=='restore',**args)
    except (OSError,ValueError,TypeError,KeyError,sqlite3.DatabaseError,UnicodeError,RecursionError,OverflowError):
        print('error: enrolled journal recovery failed; keep writers stopped and preserve private originals/pins',
              file=sys.stderr);return 2
    print(json.dumps(result,sort_keys=True));return 0


if __name__=='__main__':raise SystemExit(main())
