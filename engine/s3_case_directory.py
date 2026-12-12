"""Retain and reproduce one complete private S3 case directory without cloud calls."""

import argparse
from datetime import date
import os
from pathlib import Path
import re
import sqlite3
import sys
import tempfile
import json

from engine.discovery import s3_capture_case as case
from engine.discovery import s3_policy_review as policy

RECEIPT_LIMIT=16*1024
OUTPUT_LIMITS={case.FILES[name]:limit for name,limit in case.LIMITS.items()}
OUTPUT_LIMITS.update({'selection.json':case.SELECTION_LIMIT,'case.json':case.REPORT_LIMIT,
    'assessment.sqlite':case.ASSESSMENT_LIMIT,'queues.json':case.QUEUE_REPORT_LIMIT})


def _capture_directory(directory,*,expected_receipt_sha256,scope,queue_as_of):
    directory=Path(directory)
    raw=policy._read_input(directory/'receipt.json',RECEIPT_LIMIT)
    policy._pin(raw,expected_receipt_sha256,RECEIPT_LIMIT);receipt=policy._json(raw)
    if (type(receipt) is not dict or set(receipt)!={'schema_version','scope','queue_as_of','file_sha256'} or
            type(receipt['schema_version']) is not int or receipt['schema_version']!=1 or
            receipt['scope']!=scope or receipt['queue_as_of']!=queue_as_of or
            type(receipt['file_sha256']) is not dict or set(receipt['file_sha256'])!=set(OUTPUT_LIMITS) or
            any(type(v) is not str or re.fullmatch('[0-9a-f]{64}',v) is None for v in receipt['file_sha256'].values())):
        raise ValueError('complete expected case directory receipt required')
    if {p.name for p in directory.iterdir()}!=set(OUTPUT_LIMITS)|{'receipt.json'}:
        raise ValueError('exact closed case directory required')
    captured={}
    for name,limit in OUTPUT_LIMITS.items():
        captured[name]=policy._read_input(directory/name,limit)
        policy._pin(captured[name],receipt['file_sha256'][name],limit)
    return receipt,captured


def _reproduce(receipt,captured,snapshot,*,expected_receipt_sha256,scope,queue_as_of):
    originals={name:captured[filename] for name,filename in case.FILES.items()}
    settings=dict(scope=scope,expected_selection_sha256=receipt['file_sha256']['selection.json'],
        expected_assessment_sha256=receipt['file_sha256']['assessment.sqlite'])
    snapshot.write_bytes(captured['assessment.sqlite']);snapshot.chmod(0o600)
    checked=case.verify_case(captured['case.json'],captured['selection.json'],originals,
        assessment=snapshot,expected_report_sha256=receipt['file_sha256']['case.json'],**settings)
    queued=case.verify_case_queues(captured['queues.json'],captured['selection.json'],originals,snapshot,
        expected_report_sha256=receipt['file_sha256']['queues.json'],as_of=queue_as_of,**settings)
    return dict(status='s3_case_directory_reproduced',receipt_sha256=expected_receipt_sha256,
        retained_files=len(OUTPUT_LIMITS)+1,all_selected_originals_checked=True,
        assessment_input_verified=checked['assessment_input_verified'],assigned_item_count=queued['assigned_item_count'],
        changed_item_count=queued['changed_item_count'],queue_as_of=queue_as_of,remediation_performed=False)


def verify_directory(directory,*,expected_receipt_sha256,scope,queue_as_of):
    settings=dict(expected_receipt_sha256=expected_receipt_sha256,scope=scope,queue_as_of=queue_as_of)
    receipt,captured=_capture_directory(directory,**settings)
    with tempfile.TemporaryDirectory(prefix='s3-directory-replay-') as temporary:
        return _reproduce(receipt,captured,Path(temporary)/'assessment.sqlite',**settings)


def export_table(directory,output,*,expected_receipt_sha256,scope,queue_as_of,as_of):
    """Reproduce a complete captured case before publishing its dated display table."""
    from database.inventory_assessment_table import export_table as assessment_table
    review_date=date.fromisoformat(as_of)
    if review_date.isoformat()!=as_of or review_date<date.fromisoformat(queue_as_of):
        raise ValueError('canonical table date on or after retained queue date required')
    if Path(output).parent.resolve()==Path(directory).resolve():
        raise ValueError('table output must be outside the closed case directory')
    settings=dict(expected_receipt_sha256=expected_receipt_sha256,scope=scope,queue_as_of=queue_as_of)
    receipt,captured=_capture_directory(directory,**settings)
    with tempfile.TemporaryDirectory(prefix='s3-directory-table-') as temporary:
        snapshot=Path(temporary)/'assessment.sqlite'
        checked=_reproduce(receipt,captured,snapshot,**settings)
        table=assessment_table(snapshot,captured[case.FILES['listing']],output,
            expected_database_sha256=receipt['file_sha256']['assessment.sqlite'],as_of=review_date)
    return dict(table,status='s3_case_directory_table_exported',
        receipt_sha256=expected_receipt_sha256,retained_queue_as_of=queue_as_of,
        all_selected_originals_checked=checked['all_selected_originals_checked'],
        assessment_input_verified=checked['assessment_input_verified'],effective_exposure_verified=False)


def retain_directory(selection_path,directory_path,output,*,expected_selection_sha256,expected_directory_sha256,
                     scope,as_of,assessed_at,queue_as_of):
    output=Path(output)
    if output.exists() or output.is_symlink():raise FileExistsError('new case directory required')
    selection,originals=case.load_inputs(selection_path,expected_selection_sha256=expected_selection_sha256,scope=scope)
    owners=policy._read_input(directory_path,case.DIRECTORY_LIMIT)
    policy._pin(owners,expected_directory_sha256,case.DIRECTORY_LIMIT)
    settings=dict(expected_selection_sha256=expected_selection_sha256,scope=scope)
    with tempfile.TemporaryDirectory(prefix='.s3-case-directory-',dir=output.parent) as temporary:
        root=Path(temporary)
        files={case.FILES[name]:data for name,data in originals.items()};files['selection.json']=selection
        files['case.json']=policy._canonical(case.review_case(selection,originals,**settings))+b'\n'
        assessment=root/'assessment.sqlite'
        retained=case.assess_case(selection,originals,owners,assessment,expected_directory_sha256=expected_directory_sha256,
            as_of=as_of,assessed_at=assessed_at,**settings)
        files['assessment.sqlite']=case._assessment_data(assessment,retained['assessment_sha256'])
        queues=case.build_case_queues(selection,originals,assessment,
            expected_assessment_sha256=retained['assessment_sha256'],as_of=queue_as_of,**settings)
        files['queues.json']=policy._canonical(queues)+b'\n'
        for name,data in files.items():
            if len(data)>OUTPUT_LIMITS[name]:raise ValueError('case artifact exceeds bound')
            if name!='assessment.sqlite':policy._publish(root/name,data.decode('utf-8'))
        receipt=dict(schema_version=1,scope=scope,queue_as_of=queue_as_of,
            file_sha256={name:policy._digest(data) for name,data in files.items()})
        raw=policy._canonical(receipt)+b'\n'
        if len(raw)>RECEIPT_LIMIT:raise ValueError('directory receipt exceeds bound')
        policy._publish(root/'receipt.json',raw.decode('utf-8'))
        checked=verify_directory(root,expected_receipt_sha256=policy._digest(raw),scope=scope,queue_as_of=queue_as_of)
        created=False;linked=[]
        try:
            output.mkdir(mode=0o700);created=True
            for name in [*OUTPUT_LIMITS,'receipt.json']:
                os.link(root/name,output/name);linked.append(name)
        except BaseException:
            if created:
                for name in linked:(output/name).unlink(missing_ok=True)
                output.rmdir()
            raise
    return dict(checked,status='s3_case_directory_retained')


def exercise():
    with tempfile.TemporaryDirectory(prefix='s3-directory-demo-') as temporary:
        root=Path(temporary);inputs=root/'inputs';fixture=case.prepare_fixture(inputs)
        owners=root/'owners.json';owners.write_bytes((Path(__file__).parents[1]/'examples/ownership-directory.json').read_bytes())
        output=root/'case'
        created=retain_directory(inputs/'selection.json',owners,output,
            expected_selection_sha256=fixture['selection_sha256'],expected_directory_sha256=policy._digest(owners.read_bytes()),
            scope='synthetic',as_of='2026-11-24',assessed_at='2026-11-24T01:00:00Z',queue_as_of='2026-11-30')
        for p in inputs.iterdir():p.unlink()
        inputs.rmdir();owners.unlink()
        result=verify_directory(output,expected_receipt_sha256=created['receipt_sha256'],scope='synthetic',queue_as_of='2026-11-30')
        table=export_table(output,root/'review.csv',expected_receipt_sha256=created['receipt_sha256'],
            scope='synthetic',queue_as_of='2026-11-30',as_of='2026-12-01')
        result.update(table_finding_rows=table['finding_row_count'],
            table_unassessed_asset_rows=table['unassessed_asset_row_count'])
    return dict(result,status='s3_case_directory_exercise_passed',separate_original_paths_removed=True)


def main(argv=None):
    parser=argparse.ArgumentParser(description=__doc__,allow_abbrev=False)
    commands=parser.add_subparsers(dest='command',required=True);commands.add_parser('demo')
    for name in ('retain','verify','table'):
        sub=commands.add_parser(name,allow_abbrev=False)
        sub.add_argument('--scope',choices=('synthetic','owned','authorized'),required=True)
        sub.add_argument('--queue-as-of',required=True)
        if name in ('verify','table'):
            sub.add_argument('directory',type=Path);sub.add_argument('--expected-receipt-sha256',required=True)
            if name=='table':
                sub.add_argument('--as-of',required=True,help='table date on or after the retained queue date')
                sub.add_argument('--output',type=Path,required=True,help='new private CSV outside the case directory')
        else:
            sub.add_argument('selection_path',type=Path);sub.add_argument('--directory-path',type=Path,required=True)
            sub.add_argument('--output',type=Path,required=True)
            for field in ('selection','directory'):sub.add_argument('--expected-'+field+'-sha256',required=True)
            sub.add_argument('--as-of',required=True);sub.add_argument('--assessed-at',required=True)
    args=vars(parser.parse_args(argv));command=args.pop('command')
    try:result=exercise() if command=='demo' else {'retain':retain_directory,'verify':verify_directory,'table':export_table}[command](**args)
    except (OSError,ValueError,TypeError,KeyError,UnicodeError,RecursionError,OverflowError,sqlite3.DatabaseError):
        print('error: S3 case directory failed; check private inputs, independent pins and explicit dates',file=sys.stderr)
        return 2
    print(json.dumps(result,sort_keys=True));return 0


if __name__=='__main__':raise SystemExit(main())
